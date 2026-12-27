//! Tema e idioma do console. A escolha explícita fica em cookies próprios e é aplicada no
//! servidor (sem piscar o tema errado); sem escolha, valem o tema do sistema e o
//! `Accept-Language` do navegador.

use std::convert::Infallible;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use super::{CsrfForm, Lang, PageError};

pub const LANG_COOKIE: &str = "__Host-everydesk_lang";
pub const THEME_COOKIE: &str = "__Host-everydesk_theme";
const COOKIE_MAX_AGE_DAYS: i64 = 365;
const RETURN_TARGET_MAX_LEN: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    Auto,
    Light,
    Dark,
}

impl Theme {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }

    pub const fn choice(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// Valor de `data-theme` no `<html>`; no automático o CSS segue `prefers-color-scheme`.
    pub const fn attr(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Light => Some("light"),
            Self::Dark => Some("dark"),
        }
    }

    pub const fn color_scheme(self) -> &'static str {
        match self {
            Self::Auto => "light dark",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Prefs {
    pub lang: Lang,
    /// Idioma escolhido no console; `None` segue o navegador.
    pub lang_choice: Option<Lang>,
    pub theme: Theme,
}

impl Prefs {
    /// Cookie inválido conta como ausente: preferência de exibição nunca bloqueia a página.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let jar = CookieJar::from_headers(headers);
        let lang_choice = jar
            .get(LANG_COOKIE)
            .and_then(|cookie| Lang::from_tag(cookie.value()));
        let theme = jar
            .get(THEME_COOKIE)
            .and_then(|cookie| Theme::parse(cookie.value()))
            .unwrap_or_default();
        let lang = lang_choice
            .or_else(|| {
                headers
                    .get(header::ACCEPT_LANGUAGE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(Lang::negotiate)
            })
            .unwrap_or_default();
        Self {
            lang,
            lang_choice,
            theme,
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Prefs {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Infallible> {
        Ok(Self::from_headers(&parts.headers))
    }
}

/// Só aceita caminho do próprio console, sem barras duplas, `\` nem segmentos de ponto (também
/// codificados): nada de redirecionamento aberto nem `Location` que o `http` recusaria.
pub fn return_target(raw: &str) -> Option<&str> {
    let path = raw.split_once('?').map_or(raw, |(path, _)| path);
    let in_console = path == "/console" || path.starts_with("/console/");
    let visible_ascii = raw.bytes().all(|byte| byte.is_ascii_graphic()) && !raw.contains('\\');
    let lower = path.to_ascii_lowercase();
    let plain_path = !path.contains("//")
        && !lower.contains("%2e")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..");
    (raw.len() <= RETURN_TARGET_MAX_LEN && in_console && visible_ascii && plain_path).then_some(raw)
}

#[derive(Debug, Deserialize)]
pub struct PreferencesForm {
    #[serde(default)]
    theme: Option<String>,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default)]
    return_to: Option<String>,
}

fn preference_cookie(name: &'static str, value: &'static str) -> Cookie<'static> {
    // `Lax` em vez de `Strict` para o idioma valer também na volta do IdP ao callback do login;
    // o cookie só guarda preferência de exibição.
    Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::days(COOKIE_MAX_AGE_DAYS))
        .build()
}

fn removal(name: &'static str) -> Cookie<'static> {
    Cookie::build(name).path("/").secure(true).build()
}

/// Aplica só os campos enviados: cada botão do formulário muda uma preferência.
fn apply(jar: CookieJar, form: &PreferencesForm) -> Result<CookieJar, PageError> {
    let invalid = || {
        PageError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            Lang::err_invalid_preference,
        )
    };
    let mut jar = jar;
    if let Some(value) = form.theme.as_deref() {
        let theme = Theme::parse(value).ok_or_else(invalid)?;
        jar = match theme.attr() {
            None => jar.remove(removal(THEME_COOKIE)),
            Some(value) => jar.add(preference_cookie(THEME_COOKIE, value)),
        };
    }
    if let Some(value) = form.lang.as_deref() {
        jar = if value == "auto" {
            jar.remove(removal(LANG_COOKIE))
        } else {
            let lang = Lang::from_tag(value).ok_or_else(invalid)?;
            jar.add(preference_cookie(LANG_COOKIE, lang.tag()))
        };
    }
    Ok(jar)
}

pub async fn save(
    jar: CookieJar,
    CsrfForm { form, .. }: CsrfForm<PreferencesForm>,
) -> Result<Response, PageError> {
    let jar = apply(jar, &form)?;
    let target = form
        .return_to
        .as_deref()
        .and_then(return_target)
        .unwrap_or("/console/");
    Ok((jar, Redirect::to(target)).into_response())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(cookie: Option<&str>, accept_language: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(cookie) = cookie {
            headers.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        if let Some(value) = accept_language {
            headers.insert(
                header::ACCEPT_LANGUAGE,
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn language_comes_from_cookie_then_browser_then_default() {
        let browser_en = Prefs::from_headers(&headers(None, Some("en-US,en;q=0.9")));
        assert_eq!((browser_en.lang, browser_en.lang_choice), (Lang::En, None));

        let chosen = Prefs::from_headers(&headers(
            Some("__Host-everydesk_lang=pt-BR"),
            Some("en-US,en;q=0.9"),
        ));
        assert_eq!(
            (chosen.lang, chosen.lang_choice),
            (Lang::PtBr, Some(Lang::PtBr))
        );

        let invalid = Prefs::from_headers(&headers(Some("__Host-everydesk_lang=fr"), Some("en")));
        assert_eq!((invalid.lang, invalid.lang_choice), (Lang::En, None));

        assert_eq!(
            Prefs::from_headers(&headers(None, Some("fr"))).lang,
            Lang::PtBr
        );
        assert_eq!(Prefs::from_headers(&HeaderMap::new()), Prefs::default());
    }

    #[test]
    fn theme_cookie_is_parsed_strictly() {
        let theme = |cookie: &str| Prefs::from_headers(&headers(Some(cookie), None)).theme;
        assert_eq!(theme("__Host-everydesk_theme=dark"), Theme::Dark);
        assert_eq!(theme("__Host-everydesk_theme=light"), Theme::Light);
        assert_eq!(theme("__Host-everydesk_theme=auto"), Theme::Auto);
        assert_eq!(theme("__Host-everydesk_theme=Dark"), Theme::Auto);
        assert_eq!(theme("__Host-everydesk_theme=dark;x"), Theme::Dark);
        assert_eq!(theme("everydesk_theme=dark"), Theme::Auto);
        assert_eq!(Theme::Dark.attr(), Some("dark"));
        assert_eq!(Theme::Auto.attr(), None);
        assert_eq!(Theme::Auto.color_scheme(), "light dark");
    }

    #[test]
    fn return_target_only_allows_console_paths() {
        for ok in [
            "/console",
            "/console/",
            "/console/hosts/7c9e6679-7425-40de-944b-e07fc1f90ae7",
            "/console/audit?type=console&actor=user%3Aabc&target=",
            "/console/audit?actor=https://idp.example/x",
        ] {
            assert_eq!(return_target(ok), Some(ok), "{ok}");
        }
        let too_long = format!("/console/{}", "a".repeat(RETURN_TARGET_MAX_LEN));
        for bad in [
            "",
            "/",
            "https://evil.example/console/",
            "//evil.example/console",
            "/\\evil.example",
            "/consolex",
            "/console-admin",
            "/console//evil.example",
            "/console/../login",
            "/console/./hosts",
            "/console/%2e%2e/%2E%2E//evil.example",
            "/console/hosts\\..\\x",
            "/console/a b",
            "/console/\r\nSet-Cookie: x=1",
            "/console/é",
            "javascript:alert(1)",
            too_long.as_str(),
        ] {
            assert_eq!(return_target(bad), None, "{bad:?}");
        }
    }

    fn set_cookies(jar: CookieJar) -> Vec<String> {
        jar.into_response()
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect()
    }

    fn form(theme: Option<&str>, lang: Option<&str>) -> PreferencesForm {
        PreferencesForm {
            theme: theme.map(str::to_owned),
            lang: lang.map(str::to_owned),
            return_to: None,
        }
    }

    #[test]
    fn preferences_set_secure_cookies_and_reject_unknown_values() {
        let cookies =
            set_cookies(apply(CookieJar::new(), &form(Some("dark"), Some("en"))).unwrap());
        assert_eq!(cookies.len(), 2, "{cookies:?}");
        for cookie in &cookies {
            for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age="] {
                assert!(cookie.contains(attribute), "{cookie} sem {attribute}");
            }
        }
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("__Host-everydesk_theme=dark;"))
        );
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("__Host-everydesk_lang=en;"))
        );

        let existing = CookieJar::from_headers(&headers(
            Some("__Host-everydesk_theme=dark; __Host-everydesk_lang=en"),
            None,
        ));
        let cookies = set_cookies(apply(existing, &form(Some("auto"), None)).unwrap());
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        assert!(
            cookies[0].starts_with("__Host-everydesk_theme=;"),
            "{}",
            cookies[0]
        );
        assert!(cookies[0].contains("Max-Age=0") && cookies[0].contains("Secure"));

        assert!(apply(CookieJar::new(), &form(Some("purple"), None)).is_err());
        assert!(apply(CookieJar::new(), &form(None, Some("fr"))).is_err());
        assert!(set_cookies(apply(CookieJar::new(), &form(None, None)).unwrap()).is_empty());
    }
}
