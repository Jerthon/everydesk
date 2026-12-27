package org.everydesk.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.Process

/**
 * Mantém o app de pé fora da tela enquanto há sessão aberta: sem isto o Android o congela em segundos e fecha as
 * conexões dele (T-269). A sessão vive no núcleo; aqui fica só a notificação que o Android exige.
 */
class SessionService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == DISCONNECT) {
            onDisconnect?.invoke()
        } else if (intent != null) {
            try {
                show(notice(intent), microphone = intent.getBooleanExtra(MICROPHONE, false))
            } catch (_: IllegalStateException) {
                // O app saiu da tela antes de o serviço subir, e aí o Android não deixa. Na volta o app pede de novo.
                stopSelf()
            }
        }
        // Sem o processo não há sessão: recriar o serviço sozinho deixaria uma notificação falsa.
        return START_NOT_STICKY
    }

    private fun show(
        notice: Notification,
        microphone: Boolean,
    ) {
        val connected = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        // Antes do Android 11 o serviço não precisa dizer que usa o microfone.
        if (microphone && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                startForeground(NOTICE_ID, notice, connected or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE)
                return
            } catch (_: SecurityException) {
                // Sem a permissão, ou com o app fora da tela: a sessão segue, e na volta o app pede de novo.
            }
        }
        startForeground(NOTICE_ID, notice, connected)
    }

    /** Tirar o app dos recentes o encerra, como sem o serviço: o host não pode ficar em uso sem ninguém aqui. */
    override fun onTaskRemoved(rootIntent: Intent?) {
        stopSelf()
        Process.killProcess(Process.myPid())
    }

    private fun notice(texts: Intent): Notification {
        val title = texts.getStringExtra(TITLE)
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(CHANNEL, title, NotificationManager.IMPORTANCE_LOW))
        // O mesmo intent do ícone do app: traz de volta a tarefa aberta em vez de criar outra.
        val open =
            Intent(this, MainActivity::class.java)
                .setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val disconnect = Intent(this, SessionService::class.java).setAction(DISCONNECT)
        return Notification
            .Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_session)
            .setContentTitle(title)
            .setContentText(texts.getStringExtra(TEXT))
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
            .addAction(
                Notification.Action
                    .Builder(
                        null,
                        texts.getStringExtra(ACTION),
                        PendingIntent.getService(this, 0, disconnect, PendingIntent.FLAG_IMMUTABLE),
                    ).build(),
            ).setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    companion object {
        private const val NOTICE_ID = 1
        private const val CHANNEL = "session"
        private const val DISCONNECT = "org.everydesk.client.DISCONNECT"
        private const val TITLE = "title"
        private const val TEXT = "text"
        private const val ACTION = "disconnect"
        private const val MICROPHONE = "microphone"

        /** Quem encerra as sessões é o Dart; a atividade liga esta ponte enquanto existe. */
        var onDisconnect: (() -> Unit)? = null

        /** Os textos vêm do Dart, no idioma escolhido no app. */
        fun intent(
            context: Context,
            notice: Map<String, Any>,
        ): Intent =
            Intent(context, SessionService::class.java).apply {
                for (key in listOf(TITLE, TEXT, ACTION)) {
                    putExtra(key, notice[key] as String)
                }
                putExtra(MICROPHONE, notice[MICROPHONE] == true)
            }
    }
}
