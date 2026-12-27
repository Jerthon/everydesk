#ifndef RUNNER_EVERYDESK_PLUGIN_H_
#define RUNNER_EVERYDESK_PLUGIN_H_

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>

// Canal "everydesk/native": textura dos quadros remotos (T-112), tela cheia e captura de atalhos.
void everydesk_plugin_register(FlPluginRegistrar* registrar, GtkWindow* window);

#endif  // RUNNER_EVERYDESK_PLUGIN_H_
