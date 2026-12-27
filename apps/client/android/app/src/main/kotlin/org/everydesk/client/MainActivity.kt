package org.everydesk.client

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    /** Pedido do serviço que mantém o app conectado, enquanto há sessão aberta. */
    private var session: Intent? = null
    private var flutterHandlesBack = false
    private var microphoneAnswer: MethodChannel.Result? = null
    private val audioFocus by lazy { AudioFocus(getSystemService(AudioManager::class.java)) }

    override fun onCreate(savedInstanceState: Bundle?) {
        // O Dart abre o núcleo assim que o engine sobe, e o cofre precisa da ponte com o Keystore já pronta.
        NativeBridge.init(applicationContext, filesDir.absolutePath)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "everydesk/native")
        // Os outros métodos do canal são do runner desktop; aqui caem no caminho sem suporte nativo.
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "keepScreenOn" -> {
                    if (call.arguments == true) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    }
                    result.success(true)
                }
                "keepConnected" -> {
                    keepConnected(call.arguments<Map<String, Any>>())
                    result.success(null)
                }
                "requestMicrophone" -> requestMicrophone(result)
                "holdAudioFocus" -> {
                    audioFocus.hold(call.arguments == true)
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
        audioFocus.onVolume = { channel.invokeMethod("soundVolume", it) }
        SessionService.onDisconnect = { channel.invokeMethod("disconnect", null) }
    }

    /** Responde na hora com a permissão já dada; senão, a pessoa decide e a resposta vai depois. */
    private fun requestMicrophone(result: MethodChannel.Result) {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            result.success(true)
            return
        }
        microphoneAnswer?.success(false)
        microphoneAnswer = result
        requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), MICROPHONE_REQUEST)
    }

    private fun keepConnected(notice: Map<String, Any>?) {
        session = notice?.let { SessionService.intent(this, it) }
        setFrameworkHandlesBack(flutterHandlesBack)
        if (session == null) {
            stopService(Intent(this, SessionService::class.java))
            return
        }
        startSession()
        // Sem a permissão o serviço funciona, mas a notificação não aparece. Depois de uma recusa, não insiste.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFICATIONS_REQUEST)
        }
    }

    private fun startSession() {
        try {
            session?.let { startService(it) }
        } catch (_: IllegalStateException) {
            // Pedido com o app fora da tela, que o Android recusa: na volta o Dart pede de novo.
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
        if (requestCode == MICROPHONE_REQUEST) {
            microphoneAnswer?.success(granted)
            microphoneAnswer = null
        } else if (requestCode == NOTIFICATIONS_REQUEST && granted) {
            // A notificação do serviço já no ar só aparece publicada de novo.
            startSession()
        }
    }

    /**
     * Voltar na tela inicial fecharia o app e, com ele, a sessão aberta: só o tira da tela, como o botão Início. Com
     * sessão, o gesto passa sempre pelo Flutter, porque sozinho o Android 13 em diante pode encerrar a atividade.
     */
    override fun popSystemNavigator(): Boolean = session != null && moveTaskToBack(true)

    override fun setFrameworkHandlesBack(frameworkHandlesBack: Boolean) {
        flutterHandlesBack = frameworkHandlesBack
        super.setFrameworkHandlesBack(frameworkHandlesBack || session != null)
    }

    override fun onDestroy() {
        // Sem a atividade não há mais quem mostre nem encerre a sessão.
        SessionService.onDisconnect = null
        audioFocus.onVolume = null
        audioFocus.hold(false)
        stopService(Intent(this, SessionService::class.java))
        super.onDestroy()
    }

    private companion object {
        const val NOTIFICATIONS_REQUEST = 1
        const val MICROPHONE_REQUEST = 2
    }
}
