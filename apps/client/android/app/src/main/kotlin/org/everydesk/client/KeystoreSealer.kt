package org.everydesk.client

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// Sela os itens do cofre do núcleo Rust (SealedFileVault) com uma chave AES-256 que nunca sai do Keystore.
// Chamado por JNI a partir de crates/everydesk-ffi/src/android.rs: nomes e assinaturas fazem parte da ponte.
object KeystoreSealer {
    private const val ALIAS = "everydesk-vault"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val VERSION: Byte = 1
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    @JvmStatic
    fun seal(aad: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // O Keystore sorteia o IV: um IV escolhido aqui seria recusado.
        cipher.init(Cipher.ENCRYPT_MODE, key() ?: createKey())
        val iv = cipher.iv
        cipher.updateAAD(aad)
        val body = cipher.doFinal(plain)
        return byteArrayOf(VERSION) + iv + body
    }

    @JvmStatic
    fun open(aad: ByteArray, sealed: ByteArray): ByteArray {
        if (sealed.size <= 1 + IV_LEN || sealed[0] != VERSION) {
            throw GeneralSecurityException("item do cofre em formato desconhecido")
        }
        val key = key() ?: throw GeneralSecurityException("chave do cofre ausente")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 1, IV_LEN))
        cipher.updateAAD(aad)
        return cipher.doFinal(sealed, 1 + IV_LEN, sealed.size - 1 - IV_LEN)
    }

    private fun key(): SecretKey? {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return store.getKey(ALIAS, null) as SecretKey?
    }

    // Duas gravações simultâneas criariam duas chaves, e o item selado com a primeira não abriria mais.
    @Synchronized
    private fun createKey(): SecretKey {
        key()?.let { return it }
        return try {
            generate(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(spec)
        return generator.generateKey()
    }
}
