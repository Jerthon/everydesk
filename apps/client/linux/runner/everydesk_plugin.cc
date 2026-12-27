#include "everydesk_plugin.h"

#include <everydesk_ffi.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace {

// Quadro vazio enquanto o primeiro não chega: devolver FALSE faria o engine registrar erro.
const uint8_t kBlackPixel[4] = {0, 0, 0, 255};
constexpr size_t kMaxSamples = 600;

}  // namespace

// Textura de pixels que lê o buffer duplo RGBA mantido pela libeverydesk_ffi.
struct _EdFrameTexture {
  FlPixelBufferTexture parent_instance;
  uint64_t connection_id;
  std::mutex* stats_lock;
  std::vector<int64_t>* samples_us;
};

G_DECLARE_FINAL_TYPE(EdFrameTexture, ed_frame_texture, ED, FRAME_TEXTURE, FlPixelBufferTexture)
G_DEFINE_TYPE(EdFrameTexture, ed_frame_texture, fl_pixel_buffer_texture_get_type())

static gboolean ed_frame_texture_copy_pixels(FlPixelBufferTexture* texture,
                                             const uint8_t** out_buffer,
                                             uint32_t* width,
                                             uint32_t* height,
                                             GError** error) {
  (void)error;
  EdFrameTexture* self = ED_FRAME_TEXTURE(texture);
  // O upload do buffer anterior terminou nesta mesma thread de rasterização; ele pode ser reescrito.
  ed_texture_release(self->connection_id);
  const auto start = std::chrono::steady_clock::now();
  EdPixelBuffer frame{};
  if (ed_texture_acquire(self->connection_id, &frame) == 0 || frame.data == nullptr) {
    *out_buffer = kBlackPixel;
    *width = 1;
    *height = 1;
    return TRUE;
  }
  const int64_t elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                              std::chrono::steady_clock::now() - start)
                              .count();
  {
    std::lock_guard<std::mutex> guard(*self->stats_lock);
    self->samples_us->push_back(elapsed);
    if (self->samples_us->size() > kMaxSamples) {
      self->samples_us->erase(self->samples_us->begin());
    }
  }
  *out_buffer = frame.data;
  *width = frame.width;
  *height = frame.height;
  return TRUE;
}

static void ed_frame_texture_finalize(GObject* object) {
  EdFrameTexture* self = ED_FRAME_TEXTURE(object);
  // Só chega aqui depois do cancelamento do registro, quando o engine já não lê os buffers.
  ed_texture_close(self->connection_id);
  delete self->stats_lock;
  delete self->samples_us;
  G_OBJECT_CLASS(ed_frame_texture_parent_class)->finalize(object);
}

static void ed_frame_texture_class_init(EdFrameTextureClass* klass) {
  FL_PIXEL_BUFFER_TEXTURE_CLASS(klass)->copy_pixels = ed_frame_texture_copy_pixels;
  G_OBJECT_CLASS(klass)->finalize = ed_frame_texture_finalize;
}

static void ed_frame_texture_init(EdFrameTexture* self) {
  self->connection_id = 0;
  self->stats_lock = new std::mutex();
  self->samples_us = new std::vector<int64_t>();
}

namespace {

// Mesmo teto do `CursorImage::MAX_SIDE` do núcleo.
constexpr int64_t kMaxCursorSide = 384;

struct Plugin {
  FlTextureRegistrar* registrar = nullptr;
  GtkWindow* window = nullptr;
  FlMethodChannel* channel = nullptr;
  std::map<int64_t, EdFrameTexture*> textures;
  std::map<std::string, GdkCursor*> cursors;
  bool grabbed = false;
};

FlValue* stats_of(EdFrameTexture* texture) {
  std::vector<int64_t> samples;
  {
    std::lock_guard<std::mutex> guard(*texture->stats_lock);
    samples = *texture->samples_us;
  }
  FlValue* result = fl_value_new_map();
  fl_value_set_string_take(result, "count", fl_value_new_int(static_cast<int64_t>(samples.size())));
  if (samples.empty()) {
    return result;
  }
  std::sort(samples.begin(), samples.end());
  auto at = [&samples](double q) {
    const size_t index = std::min(samples.size() - 1, static_cast<size_t>(q * samples.size()));
    return samples[index];
  };
  fl_value_set_string_take(result, "p50_us", fl_value_new_int(at(0.50)));
  fl_value_set_string_take(result, "p95_us", fl_value_new_int(at(0.95)));
  fl_value_set_string_take(result, "max_us", fl_value_new_int(samples.back()));
  return result;
}

bool set_grab(Plugin* plugin, bool on) {
  GdkWindow* gdk_window = gtk_widget_get_window(GTK_WIDGET(plugin->window));
  if (gdk_window == nullptr) {
    return false;
  }
  GdkSeat* seat = gdk_display_get_default_seat(gdk_window_get_display(gdk_window));
  if (!on) {
    if (plugin->grabbed) {
      gdk_seat_ungrab(seat);
      plugin->grabbed = false;
    }
    return true;
  }
  // No Wayland o GTK traduz o grab de teclado em keyboard-shortcuts-inhibit (o compositor pode
  // pedir confirmação); no X11 é um grab clássico, só com a janela em foco.
  const GdkGrabStatus status = gdk_seat_grab(seat, gdk_window, GDK_SEAT_CAPABILITY_KEYBOARD, FALSE,
                                             nullptr, nullptr, nullptr, nullptr);
  plugin->grabbed = status == GDK_GRAB_SUCCESS;
  return plugin->grabbed;
}

gboolean on_focus_out(GtkWidget* widget, GdkEvent* event, gpointer user_data) {
  (void)widget;
  (void)event;
  // Perder o foco devolve os atalhos ao sistema; a UI volta a pedir o grab quando recuperar.
  set_grab(static_cast<Plugin*>(user_data), false);
  return FALSE;
}

bool int_arg(FlValue* args, int64_t* out) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_INT) {
    return false;
  }
  *out = fl_value_get_int(args);
  return true;
}

int64_t map_int(FlValue* map, const char* key) {
  FlValue* value = fl_value_lookup_string(map, key);
  return value != nullptr && fl_value_get_type(value) == FL_VALUE_TYPE_INT ? fl_value_get_int(value) : -1;
}

// Cursor do host (BGRA sem pré-multiplicar, de cima para baixo) no lugar do cursor que o Flutter
// põe na janela. Um pixel remoto vale um pixel físico, como o quadro da resolução que segue a janela.
bool create_cursor(Plugin* plugin, FlValue* args) {
  GdkWindow* gdk_window = gtk_widget_get_window(GTK_WIDGET(plugin->window));
  if (gdk_window == nullptr || args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return false;
  }
  FlValue* key = fl_value_lookup_string(args, "key");
  FlValue* bgra = fl_value_lookup_string(args, "bgra");
  const int64_t width = map_int(args, "width");
  const int64_t height = map_int(args, "height");
  const int64_t hot_x = map_int(args, "hotX");
  const int64_t hot_y = map_int(args, "hotY");
  // A imagem vem do host remoto: o tamanho confere com os bytes antes de qualquer cópia.
  if (key == nullptr || fl_value_get_type(key) != FL_VALUE_TYPE_STRING || bgra == nullptr ||
      fl_value_get_type(bgra) != FL_VALUE_TYPE_UINT8_LIST || width <= 0 || height <= 0 ||
      width > kMaxCursorSide || height > kMaxCursorSide || hot_x < 0 || hot_x >= width || hot_y < 0 ||
      hot_y >= height || fl_value_get_length(bgra) != static_cast<size_t>(width * height * 4)) {
    return false;
  }
  g_autoptr(GdkPixbuf) pixbuf = gdk_pixbuf_new(GDK_COLORSPACE_RGB, TRUE, 8, width, height);
  if (pixbuf == nullptr) {
    return false;
  }
  const uint8_t* src = fl_value_get_uint8_list(bgra);
  guchar* dst = gdk_pixbuf_get_pixels(pixbuf);
  const int stride = gdk_pixbuf_get_rowstride(pixbuf);
  for (int64_t y = 0; y < height; y++) {
    const uint8_t* in = src + y * width * 4;
    guchar* out = dst + y * stride;
    for (int64_t x = 0; x < width; x++, in += 4, out += 4) {
      out[0] = in[2];
      out[1] = in[1];
      out[2] = in[0];
      out[3] = in[3];
    }
  }
  const int scale = gdk_window_get_scale_factor(gdk_window);
  cairo_surface_t* surface = gdk_cairo_surface_create_from_pixbuf(pixbuf, scale, gdk_window);
  // O ponto quente é em coordenadas lógicas, como a superfície com a escala da janela.
  GdkCursor* cursor = gdk_cursor_new_from_surface(gdk_window_get_display(gdk_window), surface,
                                                  static_cast<double>(hot_x) / scale,
                                                  static_cast<double>(hot_y) / scale);
  cairo_surface_destroy(surface);
  if (cursor == nullptr) {
    return false;
  }
  auto [it, inserted] = plugin->cursors.emplace(fl_value_get_string(key), cursor);
  if (!inserted) {
    g_object_unref(it->second);
    it->second = cursor;
  }
  return true;
}

bool activate_cursor(Plugin* plugin, FlValue* args) {
  GdkWindow* gdk_window = gtk_widget_get_window(GTK_WIDGET(plugin->window));
  if (gdk_window == nullptr || args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_STRING) {
    return false;
  }
  auto it = plugin->cursors.find(fl_value_get_string(args));
  if (it == plugin->cursors.end()) {
    return false;
  }
  gdk_window_set_cursor(gdk_window, it->second);
  return true;
}

void delete_cursor(Plugin* plugin, FlValue* args) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_STRING) {
    return;
  }
  // A janela guarda a própria referência do cursor em uso: soltar a nossa não o desfaz.
  auto it = plugin->cursors.find(fl_value_get_string(args));
  if (it != plugin->cursors.end()) {
    g_object_unref(it->second);
    plugin->cursors.erase(it);
  }
}

void handle_call(FlMethodChannel* channel, FlMethodCall* call, gpointer user_data) {
  (void)channel;
  Plugin* plugin = static_cast<Plugin*>(user_data);
  const gchar* name = fl_method_call_get_name(call);
  FlValue* args = fl_method_call_get_args(call);
  int64_t value = 0;

  if (strcmp(name, "textureRegister") == 0 && int_arg(args, &value)) {
    if (ed_texture_open(static_cast<uint64_t>(value)) == 0) {
      fl_method_call_respond_error(call, "not_initialized", "núcleo não inicializado", nullptr, nullptr);
      return;
    }
    EdFrameTexture* texture = ED_FRAME_TEXTURE(g_object_new(ed_frame_texture_get_type(), nullptr));
    texture->connection_id = static_cast<uint64_t>(value);
    fl_texture_registrar_register_texture(plugin->registrar, FL_TEXTURE(texture));
    const int64_t id = fl_texture_get_id(FL_TEXTURE(texture));
    plugin->textures[id] = texture;
    g_autoptr(FlValue) result = fl_value_new_int(id);
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "textureFrameAvailable") == 0 && int_arg(args, &value)) {
    auto it = plugin->textures.find(value);
    if (it != plugin->textures.end()) {
      fl_texture_registrar_mark_texture_frame_available(plugin->registrar, FL_TEXTURE(it->second));
    }
    fl_method_call_respond_success(call, nullptr, nullptr);
    return;
  }
  if (strcmp(name, "textureUnregister") == 0 && int_arg(args, &value)) {
    auto it = plugin->textures.find(value);
    if (it != plugin->textures.end()) {
      fl_texture_registrar_unregister_texture(plugin->registrar, FL_TEXTURE(it->second));
      g_object_unref(it->second);
      plugin->textures.erase(it);
    }
    fl_method_call_respond_success(call, nullptr, nullptr);
    return;
  }
  if (strcmp(name, "textureStats") == 0 && int_arg(args, &value)) {
    auto it = plugin->textures.find(value);
    g_autoptr(FlValue) result = it == plugin->textures.end() ? fl_value_new_null() : stats_of(it->second);
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "setFullscreen") == 0 && args != nullptr &&
      fl_value_get_type(args) == FL_VALUE_TYPE_BOOL) {
    if (fl_value_get_bool(args)) {
      gtk_window_fullscreen(plugin->window);
    } else {
      gtk_window_unfullscreen(plugin->window);
    }
    g_autoptr(FlValue) result = fl_value_new_bool(TRUE);
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "grabKeyboard") == 0 && args != nullptr &&
      fl_value_get_type(args) == FL_VALUE_TYPE_BOOL) {
    g_autoptr(FlValue) result = fl_value_new_bool(set_grab(plugin, fl_value_get_bool(args)));
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "cursorCreate") == 0) {
    g_autoptr(FlValue) result = fl_value_new_bool(create_cursor(plugin, args));
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "cursorActivate") == 0) {
    g_autoptr(FlValue) result = fl_value_new_bool(activate_cursor(plugin, args));
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  // Bandeja (T-236): fechar a janela a esconde, e o ícone a traz de volta.
  if (strcmp(name, "windowShow") == 0) {
    gtk_widget_show(GTK_WIDGET(plugin->window));
    gtk_window_present(plugin->window);
    fl_method_call_respond_success(call, nullptr, nullptr);
    return;
  }
  if (strcmp(name, "windowHide") == 0) {
    gtk_widget_hide(GTK_WIDGET(plugin->window));
    fl_method_call_respond_success(call, nullptr, nullptr);
    return;
  }
  if (strcmp(name, "windowVisible") == 0) {
    g_autoptr(FlValue) result = fl_value_new_bool(gtk_widget_get_visible(GTK_WIDGET(plugin->window)));
    fl_method_call_respond_success(call, result, nullptr);
    return;
  }
  if (strcmp(name, "cursorDelete") == 0) {
    delete_cursor(plugin, args);
    fl_method_call_respond_success(call, nullptr, nullptr);
    return;
  }
  fl_method_call_respond_not_implemented(call, nullptr);
}

void destroy_plugin(gpointer data) {
  Plugin* plugin = static_cast<Plugin*>(data);
  for (auto& entry : plugin->textures) {
    fl_texture_registrar_unregister_texture(plugin->registrar, FL_TEXTURE(entry.second));
    g_object_unref(entry.second);
  }
  for (auto& entry : plugin->cursors) {
    g_object_unref(entry.second);
  }
  delete plugin;
}

}  // namespace

void everydesk_plugin_register(FlPluginRegistrar* registrar, GtkWindow* window) {
  Plugin* plugin = new Plugin();
  plugin->registrar = fl_plugin_registrar_get_texture_registrar(registrar);
  plugin->window = window;
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  plugin->channel = fl_method_channel_new(fl_plugin_registrar_get_messenger(registrar), "everydesk/native",
                                          FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(plugin->channel, handle_call, plugin, destroy_plugin);
  g_signal_connect(window, "focus-out-event", G_CALLBACK(on_focus_out), plugin);
}
