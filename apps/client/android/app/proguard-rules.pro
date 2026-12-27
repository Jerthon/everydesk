# Chamadas pelo núcleo Rust por JNI: o R8 não enxerga esse uso e removeria ou renomearia as classes.
-keep class org.everydesk.client.KeystoreSealer { *; }
-keep class org.everydesk.client.NativeBridge { *; }
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
