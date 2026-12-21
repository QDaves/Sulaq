pub const LANGUAGES: &[&str] = &["en", "nl", "fr", "de", "es", "pt", "it", "fi", "tr"];

pub fn index_for(code: &str) -> i32 {
    LANGUAGES
        .iter()
        .position(|&item| item.eq_ignore_ascii_case(code))
        .unwrap_or(0) as i32
}

pub fn code_for(index: i32) -> &'static str {
    LANGUAGES.get(index as usize).copied().unwrap_or("en")
}

pub fn normalize(code: &str) -> &'static str {
    let prefix = code
        .trim()
        .split(['-', '_', '.'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    LANGUAGES
        .iter()
        .copied()
        .find(|&item| item == prefix)
        .unwrap_or("en")
}

pub fn apply(code: &str) {
    let normalized = normalize(code);
    if normalized == "en" {
        let _ = slint::select_bundled_translation("");
    } else {
        let _ = slint::select_bundled_translation(normalized);
    }
}

pub fn detect_system_language() -> String {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
        }
        let mut buffer = [0u16; 85];
        let written = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
        if written > 1 {
            let text = String::from_utf16_lossy(&buffer[..(written as usize - 1)]);
            return normalize(&text).to_owned();
        }
    }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(key)
            && !value.is_empty()
        {
            return normalize(&value).to_owned();
        }
    }
    "en".to_owned()
}

pub fn saved(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Gespeichert",
        "nl" => "Opgeslagen",
        "fr" => "Enregistré",
        "es" => "Guardado",
        "pt" => "Salvo",
        "it" => "Salvato",
        "fi" => "Tallennettu",
        "tr" => "Kaydedildi",
        _ => "Saved",
    }
}

pub fn all_categories(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Alle Kategorien",
        "nl" => "Alle categorieën",
        "fr" => "Toutes les catégories",
        "es" => "Todas las categorías",
        "pt" => "Todas as categorias",
        "it" => "Tutte le categorie",
        "fi" => "Kaikki luokat",
        "tr" => "Tüm kategoriler",
        _ => "All categories",
    }
}

pub fn sent(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Gesendet",
        "nl" => "Verzonden",
        "fr" => "Envoyé",
        "es" => "Enviado",
        "pt" => "Enviado",
        "it" => "Inviato",
        "fi" => "Lähetetty",
        "tr" => "Gönderildi",
        _ => "Sent",
    }
}

pub fn ready(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Bereit",
        "nl" => "Gereed",
        "fr" => "Prêt",
        "es" => "Listo",
        "pt" => "Pronto",
        "it" => "Pronto",
        "fi" => "Valmis",
        "tr" => "Hazır",
        _ => "Idle",
    }
}

pub fn waiting(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Warte auf Verbindung",
        "nl" => "Wachten op verbinding",
        "fr" => "En attente de connexion",
        "es" => "Esperando conexión",
        "pt" => "Aguardando conexão",
        "it" => "In attesa di connessione",
        "fi" => "Odotetaan yhteyttä",
        "tr" => "Bağlantı bekleniyor",
        _ => "Listening",
    }
}

pub fn ca_installed(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Im Benutzerspeicher installiert",
        "nl" => "Geïnstalleerd in gebruikersopslag",
        "fr" => "Installé dans le magasin utilisateur",
        "es" => "Instalado en el almacén del usuario",
        "pt" => "Instalado no repositório do usuário",
        "it" => "Installato nell'archivio utente",
        "fi" => "Asennettu käyttäjän varmennesäilöön",
        "tr" => "Kullanıcı deposuna yüklendi",
        _ => "Installed in user trust store",
    }
}

pub fn ca_removed(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Aus dem Benutzerspeicher entfernt",
        "nl" => "Verwijderd uit gebruikersopslag",
        "fr" => "Supprimé du magasin utilisateur",
        "es" => "Eliminado del almacén del usuario",
        "pt" => "Removido do repositório do usuário",
        "it" => "Rimosso dall'archivio utente",
        "fi" => "Poistettu käyttäjän varmennesäilöstä",
        "tr" => "Kullanıcı deposundan kaldırıldı",
        _ => "Removed from user trust store",
    }
}

#[cfg(feature = "debug-tools")]
pub fn debug_seeded(lang: &str, count: usize, elapsed_ms: u128) -> String {
    match normalize(lang) {
        "de" => format!("{count} Pakete in {elapsed_ms} ms"),
        "nl" => format!("{count} pakketten in {elapsed_ms} ms"),
        "fr" => format!("{count} paquets en {elapsed_ms} ms"),
        "es" => format!("{count} paquetes en {elapsed_ms} ms"),
        "pt" => format!("{count} pacotes em {elapsed_ms} ms"),
        "it" => format!("{count} pacchetti in {elapsed_ms} ms"),
        "fi" => format!("{count} pakettia ajassa {elapsed_ms} ms"),
        "tr" => format!("{count} paket, {elapsed_ms} ms"),
        _ => format!("{count} packets in {elapsed_ms} ms"),
    }
}

pub fn empty_payload(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "(leere Nutzlast)",
        "nl" => "(lege payload)",
        "fr" => "(charge utile vide)",
        "es" => "(carga útil vacía)",
        "pt" => "(conteúdo vazio)",
        "it" => "(payload vuoto)",
        "fi" => "(tyhjä kuorma)",
        "tr" => "(boş veri)",
        _ => "(empty payload)",
    }
}

pub fn auto_target(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Automatisch",
        "nl" => "Automatisch",
        "fr" => "Automatique",
        "es" => "Automático",
        "pt" => "Automático",
        "it" => "Automatico",
        "fi" => "Automaattinen",
        "tr" => "Otomatik",
        _ => "Automatic",
    }
}

pub fn custom_target(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Eigener Server",
        "nl" => "Aangepast",
        "fr" => "Personnalisé",
        "es" => "Personalizado",
        "pt" => "Personalizado",
        "it" => "Personalizzato",
        "fi" => "Mukautettu",
        "tr" => "Özel",
        _ => "Custom",
    }
}

pub fn session_label(lang: &str, number: usize) -> String {
    match normalize(lang) {
        "de" => format!("Sitzung {number}"),
        "nl" => format!("Sessie {number}"),
        "fr" | "en" => format!("Session {number}"),
        "es" => format!("Sesión {number}"),
        "pt" => format!("Sessão {number}"),
        "it" => format!("Sessione {number}"),
        "fi" => format!("Istunto {number}"),
        "tr" => format!("Oturum {number}"),
        _ => format!("Session {number}"),
    }
}

pub fn browser_in_session(lang: &str, session: usize) -> String {
    match normalize(lang) {
        "de" => format!("Sitzung\u{a0}{session} nutzt den Browser-Proxy schon mit anderen Einstellungen. Wähle dasselbe Hotel wie dort oder „Automatisch“ in beiden."),
        "nl" => format!("Sessie\u{a0}{session} gebruikt de browserproxy al met andere instellingen. Kies hetzelfde hotel als daar of “Automatisch” in beide."),
        "fr" => format!("La session\u{a0}{session} utilise déjà le proxy du navigateur avec d’autres paramètres. Choisissez le même hôtel ou « Automatique » dans les deux."),
        "es" => format!("La sesión\u{a0}{session} ya usa el proxy del navegador con otros ajustes. Elige el mismo hotel o «Automático» en ambas."),
        "pt" => format!("A sessão\u{a0}{session} já usa o proxy do navegador com outras configurações. Escolha o mesmo hotel ou “Automático” nas duas."),
        "it" => format!("La sessione\u{a0}{session} usa già il proxy del browser con altre impostazioni. Scegli lo stesso hotel o «Automatico» in entrambe."),
        "fi" => format!("Istunto\u{a0}{session} käyttää jo selaimen välityspalvelinta eri asetuksilla. Valitse sama hotelli tai ”Automaattinen” molempiin."),
        "tr" => format!("Oturum\u{a0}{session} tarayıcı proxy'sini başka ayarlarla zaten kullanıyor. İkisinde de aynı oteli veya “Otomatik”i seçin."),
        _ => format!("Session\u{a0}{session} already uses the browser proxy with other settings. Pick the same hotel as there, or “Automatic” in both."),
    }
}

pub fn hotel_in_session(lang: &str, session: usize) -> String {
    match normalize(lang) {
        "de" => format!("Sitzung\u{a0}{session} leitet dieses Hotel schon um. Wähle dasselbe Hotel wie dort, dann teilen sich beide Sitzungen die Verbindung."),
        "nl" => format!("Sessie\u{a0}{session} leidt dit hotel al om. Kies hetzelfde hotel als daar, dan delen beide sessies de verbinding."),
        "fr" => format!("La session\u{a0}{session} redirige déjà cet hôtel. Choisissez le même hôtel, les deux sessions partageront la connexion."),
        "es" => format!("La sesión\u{a0}{session} ya redirige este hotel. Elige el mismo hotel y ambas sesiones compartirán la conexión."),
        "pt" => format!("A sessão\u{a0}{session} já redireciona este hotel. Escolha o mesmo hotel e as duas sessões compartilham a conexão."),
        "it" => format!("La sessione\u{a0}{session} reindirizza già questo hotel. Scegli lo stesso hotel e le due sessioni condivideranno la connessione."),
        "fi" => format!("Istunto\u{a0}{session} ohjaa jo tämän hotellin. Valitse sama hotelli, niin molemmat istunnot jakavat yhteyden."),
        "tr" => format!("Oturum\u{a0}{session} bu oteli zaten yönlendiriyor. Aynı oteli seçin, iki oturum bağlantıyı paylaşır."),
        _ => format!("Session\u{a0}{session} already redirects this hotel. Pick the same hotel as there and both sessions share the connection."),
    }
}

pub fn socks_in_session(lang: &str, session: usize) -> String {
    match normalize(lang) {
        "de" => format!("Sitzung\u{a0}{session} nutzt dieses Hotel schon mit anderen SOCKS-Einstellungen. Gleiche sie an oder trenne Sitzung\u{a0}{session}."),
        "nl" => format!("Sessie\u{a0}{session} gebruikt dit hotel al met andere SOCKS-instellingen. Pas ze aan of verbreek sessie\u{a0}{session}."),
        "fr" => format!("La session\u{a0}{session} utilise déjà cet hôtel avec d’autres paramètres SOCKS. Alignez-les ou déconnectez la session\u{a0}{session}."),
        "es" => format!("La sesión\u{a0}{session} ya usa este hotel con otros ajustes SOCKS. Iguálalos o desconecta la sesión\u{a0}{session}."),
        "pt" => format!("A sessão\u{a0}{session} já usa este hotel com outras configurações SOCKS. Iguale-as ou desconecte a sessão\u{a0}{session}."),
        "it" => format!("La sessione\u{a0}{session} usa già questo hotel con altre impostazioni SOCKS. Allineale o disconnetti la sessione\u{a0}{session}."),
        "fi" => format!("Istunto\u{a0}{session} käyttää tätä hotellia jo eri SOCKS-asetuksilla. Yhtenäistä ne tai katkaise istunto\u{a0}{session}."),
        "tr" => format!("Oturum\u{a0}{session} bu oteli zaten farklı SOCKS ayarlarıyla kullanıyor. Ayarları eşitleyin veya oturum\u{a0}{session} bağlantısını kesin."),
        _ => format!("Session\u{a0}{session} already uses this hotel with other SOCKS settings. Match them or disconnect session\u{a0}{session}."),
    }
}

pub fn browser_taken(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Ein anderes Sulaq-Fenster fängt den Browser schon ab. Verbinde weitere Konten dort, sie erscheinen als eigene Sitzungen.",
        "nl" => "Een ander Sulaq-venster onderschept de browser al. Verbind extra accounts daar, ze verschijnen als aparte sessies.",
        "fr" => "Une autre fenêtre Sulaq intercepte déjà le navigateur. Connectez les autres comptes là-bas, ils apparaissent comme sessions séparées.",
        "es" => "Otra ventana de Sulaq ya intercepta el navegador. Conecta las demás cuentas allí, aparecen como sesiones propias.",
        "pt" => "Outra janela do Sulaq já intercepta o navegador. Conecte as outras contas lá, elas aparecem como sessões próprias.",
        "it" => "Un'altra finestra di Sulaq intercetta già il browser. Connetti lì gli altri account, appaiono come sessioni separate.",
        "fi" => "Toinen Sulaq-ikkuna sieppaa jo selaimen. Yhdistä muut tilit siellä, ne näkyvät omina istuntoinaan.",
        "tr" => "Başka bir Sulaq penceresi tarayıcıyı zaten yakalıyor. Diğer hesapları orada bağlayın, ayrı oturumlar olarak görünürler.",
        _ => "Another Sulaq window already intercepts the browser. Connect further accounts there, they show up as separate sessions.",
    }
}

#[cfg(target_os = "macos")]
pub fn browser_missing(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Kein passender Browser gefunden. Installiere Google Chrome, Microsoft Edge, Brave, Chromium oder Vivaldi.",
        "nl" => "Geen geschikte browser gevonden. Installeer Google Chrome, Microsoft Edge, Brave, Chromium of Vivaldi.",
        "fr" => "Aucun navigateur compatible trouvé. Installez Google Chrome, Microsoft Edge, Brave, Chromium ou Vivaldi.",
        "es" => "No se encontró ningún navegador compatible. Instala Google Chrome, Microsoft Edge, Brave, Chromium o Vivaldi.",
        "pt" => "Nenhum navegador compatível encontrado. Instale o Google Chrome, Microsoft Edge, Brave, Chromium ou Vivaldi.",
        "it" => "Nessun browser compatibile trovato. Installa Google Chrome, Microsoft Edge, Brave, Chromium o Vivaldi.",
        "fi" => "Sopivaa selainta ei löytynyt. Asenna Google Chrome, Microsoft Edge, Brave, Chromium tai Vivaldi.",
        "tr" => "Uygun tarayıcı bulunamadı. Google Chrome, Microsoft Edge, Brave, Chromium veya Vivaldi kurun.",
        _ => "No suitable browser found. Install Google Chrome, Microsoft Edge, Brave, Chromium or Vivaldi.",
    }
}

pub fn hotel_taken(lang: &str, domain: &str) -> String {
    match normalize(lang) {
        "de" => format!("{domain} wird schon von einem anderen Sulaq-Fenster umgeleitet. Verbinde weitere Konten dort, sie erscheinen als eigene Sitzungen."),
        "nl" => format!("{domain} wordt al door een ander Sulaq-venster omgeleid. Verbind extra accounts daar, ze verschijnen als aparte sessies."),
        "fr" => format!("{domain} est déjà redirigé par une autre fenêtre Sulaq. Connectez les autres comptes là-bas, ils apparaissent comme sessions séparées."),
        "es" => format!("Otra ventana de Sulaq ya redirige {domain}. Conecta las demás cuentas allí, aparecen como sesiones propias."),
        "pt" => format!("Outra janela do Sulaq já redireciona {domain}. Conecte as outras contas lá, elas aparecem como sessões próprias."),
        "it" => format!("Un'altra finestra di Sulaq reindirizza già {domain}. Connetti lì gli altri account, appaiono come sessioni separate."),
        "fi" => format!("Toinen Sulaq-ikkuna ohjaa jo osoitteen {domain}. Yhdistä muut tilit siellä, ne näkyvät omina istuntoinaan."),
        "tr" => format!("{domain} zaten başka bir Sulaq penceresi tarafından yönlendiriliyor. Diğer hesapları orada bağlayın, ayrı oturumlar olarak görünürler."),
        _ => format!("{domain} is already redirected by another Sulaq window. Connect further accounts there, they show up as separate sessions."),
    }
}

pub fn session_offline(lang: &str, number: usize) -> String {
    match normalize(lang) {
        "de" => format!("Sitzung {number} ist getrennt"),
        "nl" => format!("Sessie {number} is niet verbonden"),
        "fr" => format!("La session {number} est déconnectée"),
        "es" => format!("La sesión {number} está desconectada"),
        "pt" => format!("A sessão {number} está desconectada"),
        "it" => format!("La sessione {number} è disconnessa"),
        "fi" => format!("Istunto {number} ei ole yhteydessä"),
        "tr" => format!("Oturum {number} bağlı değil"),
        _ => format!("Session {number} is disconnected"),
    }
}

pub fn custom_target_missing(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Gib ein Ziel im Format host:port ein, zum Beispiel 127.0.0.1:30000.",
        "nl" => "Voer een doel in als host:poort, bijvoorbeeld 127.0.0.1:30000.",
        "fr" => "Saisissez une cible au format hôte:port, par exemple 127.0.0.1:30000.",
        "es" => "Introduce un destino como host:puerto, por ejemplo 127.0.0.1:30000.",
        "pt" => "Informe um destino no formato host:porta, por exemplo 127.0.0.1:30000.",
        "it" => "Inserisci una destinazione nel formato host:porta, ad esempio 127.0.0.1:30000.",
        "fi" => "Anna kohde muodossa isäntä:portti, esimerkiksi 127.0.0.1:30000.",
        "tr" => "Hedefi sunucu:port biçiminde girin, örneğin 127.0.0.1:30000.",
        _ => "Enter a target as host:port, for example 127.0.0.1:30000.",
    }
}

pub fn unknown_name(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Unbekannt",
        "nl" => "Onbekend",
        "fr" => "Inconnu",
        "es" => "Desconocido",
        "pt" => "Desconhecido",
        "it" => "Sconosciuto",
        "fi" => "Tuntematon",
        "tr" => "Bilinmeyen",
        _ => "Unknown",
    }
}

pub fn unknown_header(lang: &str, name: &str) -> String {
    match normalize(lang) {
        "de" => format!("Unbekannter Header \"{name}\""),
        "nl" => format!("Onbekende header \"{name}\""),
        "fr" => format!("En-tête inconnu \"{name}\""),
        "es" => format!("Cabecera desconocida \"{name}\""),
        "pt" => format!("Cabeçalho desconhecido \"{name}\""),
        "it" => format!("Header sconosciuto \"{name}\""),
        "fi" => format!("Tuntematon otsake \"{name}\""),
        "tr" => format!("Bilinmeyen başlık \"{name}\""),
        _ => format!("Unknown header \"{name}\""),
    }
}

pub fn known_both_directions(lang: &str, label: &str, bytes: usize) -> String {
    match normalize(lang) {
        "de" => format!("{label} in beiden Richtungen bekannt · {bytes} Bytes"),
        "nl" => format!("{label} bekend in beide richtingen · {bytes} bytes"),
        "fr" => format!("{label} connu dans les deux sens · {bytes} octets"),
        "es" => format!("{label} conocido en ambas direcciones · {bytes} bytes"),
        "pt" => format!("{label} conhecido nos dois sentidos · {bytes} bytes"),
        "it" => format!("{label} noto in entrambe le direzioni · {bytes} byte"),
        "fi" => format!("{label} tunnettu molempiin suuntiin · {bytes} tavua"),
        "tr" => format!("{label} her iki yönde de biliniyor · {bytes} bayt"),
        _ => format!("{label} known in both directions · {bytes} bytes"),
    }
}

pub fn header_bytes(lang: &str, label: &str, bytes: usize) -> String {
    match normalize(lang) {
        "de" => format!("{label} · {bytes} Bytes"),
        "fr" => format!("{label} · {bytes} octets"),
        "it" => format!("{label} · {bytes} byte"),
        "fi" => format!("{label} · {bytes} tavua"),
        "tr" => format!("{label} · {bytes} bayt"),
        _ => format!("{label} · {bytes} bytes"),
    }
}

pub fn rule_fallback(lang: &str, target: &str) -> String {
    match normalize(lang) {
        "de" => format!("Regel {target}"),
        "nl" => format!("Regel {target}"),
        "fr" => format!("Règle {target}"),
        "es" => format!("Regla {target}"),
        "pt" => format!("Regra {target}"),
        "it" => format!("Regola {target}"),
        "fi" => format!("Sääntö {target}"),
        "tr" => format!("Kural {target}"),
        _ => format!("Rule {target}"),
    }
}

pub fn block_label(lang: &str, target: &str) -> String {
    match normalize(lang) {
        "de" => format!("Blockiere {target}"),
        "nl" => format!("Blokkeer {target}"),
        "fr" => format!("Bloquer {target}"),
        "es" => format!("Bloquear {target}"),
        "pt" => format!("Bloquear {target}"),
        "it" => format!("Blocca {target}"),
        "fi" => format!("Estä {target}"),
        "tr" => format!("Engelle {target}"),
        _ => format!("Block {target}"),
    }
}

pub fn schedule_fallback(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Wiederholung",
        "nl" => "Herhaling",
        "fr" => "Répétition",
        "es" => "Repetición",
        "pt" => "Repetição",
        "it" => "Ripetizione",
        "fi" => "Toisto",
        "tr" => "Tekrar",
        _ => "Repeat",
    }
}

pub fn unsafe_packet(lang: &str, header_id: u16) -> String {
    match normalize(lang) {
        "de" => format!("Header {header_id} nicht als sicher bekannt (Entwicklermodus erforderlich)"),
        "nl" => format!("Header {header_id} is niet veilig verklaard (ontwikkelaarsmodus vereist)"),
        "fr" => format!("En-tête {header_id} non vérifié comme sûr (mode développeur requis)"),
        "es" => format!("Cabecera {header_id} no reconocida como segura (requiere modo desarrollador)"),
        "pt" => format!("Cabeçalho {header_id} não reconhecido como seguro (requer modo desenvolvedor)"),
        "it" => format!("Header {header_id} non riconosciuto come sicuro (richiede modalità sviluppatore)"),
        "fi" => format!("Otsake {header_id} ei ole vahvistettu turvalliseksi (kehittäjätila vaaditaan)"),
        "tr" => format!("Başlık {header_id} güvenli olarak bilinmiyor (geliştirici modu gerekli)"),
        _ => format!("Header {header_id} is not known safe (developer mode required)"),
    }
}

pub fn ext_connected(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Verbunden",
        "nl" => "Verbonden",
        "fr" => "Connecté",
        "es" => "Conectado",
        "pt" => "Conectado",
        "it" => "Connesso",
        "fi" => "Yhdistetty",
        "tr" => "Bağlı",
        _ => "Connected",
    }
}

pub fn ext_starting(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Startet",
        "nl" => "Starten",
        "fr" => "Démarrage",
        "es" => "Iniciando",
        "pt" => "Iniciando",
        "it" => "Avvio",
        "fi" => "Käynnistyy",
        "tr" => "Başlatılıyor",
        _ => "Starting",
    }
}

pub fn ext_stopped(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Gestoppt",
        "nl" => "Gestopt",
        "fr" => "Arrêté",
        "es" => "Detenido",
        "pt" => "Parado",
        "it" => "Fermato",
        "fi" => "Pysäytetty",
        "tr" => "Durduruldu",
        _ => "Stopped",
    }
}

pub fn ext_external(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Extern",
        "nl" => "Extern",
        "fr" => "Externe",
        "es" => "Externo",
        "pt" => "Externo",
        "it" => "Esterno",
        "fi" => "Ulkoinen",
        "tr" => "Harici",
        _ => "External",
    }
}

pub fn packets_batch_summary(lang: &str, count: usize, bytes: usize) -> String {
    match normalize(lang) {
        "de" => format!("{count} Pakete · {bytes} Bytes"),
        "nl" => format!("{count} pakketten · {bytes} bytes"),
        "fr" => format!("{count} paquets · {bytes} octets"),
        "es" => format!("{count} paquetes · {bytes} bytes"),
        "pt" => format!("{count} pacotes · {bytes} bytes"),
        "it" => format!("{count} pacchetti · {bytes} byte"),
        "fi" => format!("{count} pakettia · {bytes} tavua"),
        "tr" => format!("{count} paket · {bytes} bayt"),
        _ => format!("{count} packets · {bytes} bytes"),
    }
}

pub fn ca_not_installed(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Zertifikat wurde nicht installiert",
        "nl" => "Certificaat is niet geïnstalleerd",
        "fr" => "Le certificat n'a pas été installé",
        "es" => "El certificado no se instaló",
        "pt" => "O certificado não foi instalado",
        "it" => "Il certificato non è stato installato",
        "fi" => "Varmennetta ei asennettu",
        "tr" => "Sertifika yüklenmedi",
        _ => "Root CA certificate was not installed",
    }
}

pub fn exported(lang: &str, count: usize, file: &str) -> String {
    match normalize(lang) {
        "de" => format!("{count} Pakete in {file} exportiert"),
        "nl" => format!("{count} pakketten geëxporteerd naar {file}"),
        "fr" => format!("{count} paquets exportés vers {file}"),
        "es" => format!("{count} paquetes exportados a {file}"),
        "pt" => format!("{count} pacotes exportados para {file}"),
        "it" => format!("{count} pacchetti esportati in {file}"),
        "fi" => format!("{count} pakettia viety tiedostoon {file}"),
        "tr" => format!("{count} paket {file} dosyasına aktarıldı"),
        _ => format!("Exported {count} packets to {file}"),
    }
}

pub fn imported(lang: &str, count: usize) -> String {
    match normalize(lang) {
        "de" => format!("{count} Pakete geladen"),
        "nl" => format!("{count} pakketten geladen"),
        "fr" => format!("{count} paquets chargés"),
        "es" => format!("{count} paquetes cargados"),
        "pt" => format!("{count} pacotes carregados"),
        "it" => format!("{count} pacchetti caricati"),
        "fi" => format!("{count} pakettia ladattu"),
        "tr" => format!("{count} paket yüklendi"),
        _ => format!("Loaded {count} packets"),
    }
}

pub fn export_failed(lang: &str, error: &str) -> String {
    match normalize(lang) {
        "de" => format!("Export fehlgeschlagen: {error}"),
        "nl" => format!("Exporteren mislukt: {error}"),
        "fr" => format!("Échec de l'exportation : {error}"),
        "es" => format!("Error al exportar: {error}"),
        "pt" => format!("Falha ao exportar: {error}"),
        "it" => format!("Esportazione non riuscita: {error}"),
        "fi" => format!("Vienti epäonnistui: {error}"),
        "tr" => format!("Dışa aktarma başarısız: {error}"),
        _ => format!("Export failed: {error}"),
    }
}

pub fn import_failed(lang: &str, error: &str) -> String {
    match normalize(lang) {
        "de" => format!("Aufzeichnung konnte nicht geöffnet werden: {error}"),
        "nl" => format!("Opname kon niet worden geopend: {error}"),
        "fr" => format!("Impossible d'ouvrir la capture : {error}"),
        "es" => format!("No se pudo abrir la captura: {error}"),
        "pt" => format!("Não foi possível abrir a captura: {error}"),
        "it" => format!("Impossibile aprire la cattura: {error}"),
        "fi" => format!("Tallennetta ei voitu avata: {error}"),
        "tr" => format!("Kayıt açılamadı: {error}"),
        _ => format!("Could not open capture: {error}"),
    }
}

pub fn resent(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Erneut gesendet",
        "nl" => "Opnieuw verzonden",
        "fr" => "Renvoyé",
        "es" => "Reenviado",
        "pt" => "Reenviado",
        "it" => "Inviato di nuovo",
        "fi" => "Lähetetty uudelleen",
        "tr" => "Yeniden gönderildi",
        _ => "Sent again",
    }
}

pub fn send_failed(lang: &str, error: &str) -> String {
    match normalize(lang) {
        "de" => format!("Senden fehlgeschlagen: {error}"),
        "nl" => format!("Verzenden mislukt: {error}"),
        "fr" => format!("Échec de l'envoi : {error}"),
        "es" => format!("Error al enviar: {error}"),
        "pt" => format!("Falha ao enviar: {error}"),
        "it" => format!("Invio non riuscito: {error}"),
        "fi" => format!("Lähetys epäonnistui: {error}"),
        "tr" => format!("Gönderme başarısız: {error}"),
        _ => format!("Sending failed: {error}"),
    }
}

pub fn sent_batch(lang: &str, count: usize) -> String {
    match normalize(lang) {
        "de" => format!("{count} Pakete gesendet"),
        "nl" => format!("{count} pakketten verzonden"),
        "fr" => format!("{count} paquets envoyés"),
        "es" => format!("{count} paquetes enviados"),
        "pt" => format!("{count} pacotes enviados"),
        "it" => format!("{count} pacchetti inviati"),
        "fi" => format!("{count} pakettia lähetetty"),
        "tr" => format!("{count} paket gönderildi"),
        _ => format!("Sent {count} packets"),
    }
}

pub fn rule_created(lang: &str, label: &str) -> String {
    match normalize(lang) {
        "de" => format!("Regel erstellt: {label}"),
        "nl" => format!("Regel aangemaakt: {label}"),
        "fr" => format!("Règle créée : {label}"),
        "es" => format!("Regla creada: {label}"),
        "pt" => format!("Regra criada: {label}"),
        "it" => format!("Regola creata: {label}"),
        "fi" => format!("Sääntö luotu: {label}"),
        "tr" => format!("Kural oluşturuldu: {label}"),
        _ => format!("Rule created: {label}"),
    }
}

pub fn rule_find_empty(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Gib den Text ein, der ersetzt werden soll.",
        "nl" => "Voer de tekst in die vervangen moet worden.",
        "fr" => "Saisissez le texte à rechercher.",
        "es" => "Introduce el texto que se debe buscar.",
        "pt" => "Digite o texto a procurar.",
        "it" => "Inserisci il testo da cercare.",
        "fi" => "Anna etsittävä teksti.",
        "tr" => "Aranacak metni girin.",
        _ => "Enter the text to find.",
    }
}

pub fn rule_number_invalid(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Beide Werte müssen ganze Zahlen sein.",
        "nl" => "Beide waarden moeten gehele getallen zijn.",
        "fr" => "Les deux valeurs doivent être des nombres entiers.",
        "es" => "Ambos valores deben ser números enteros.",
        "pt" => "Ambos os valores devem ser números inteiros.",
        "it" => "Entrambi i valori devono essere numeri interi.",
        "fi" => "Molempien arvojen on oltava kokonaislukuja.",
        "tr" => "Her iki değer de tam sayı olmalıdır.",
        _ => "Both values must be whole numbers.",
    }
}

pub fn direction_word(lang: &str, incoming: bool) -> &'static str {
    match (normalize(lang), incoming) {
        ("de", true) => "eingehend",
        ("de", false) => "ausgehend",
        ("nl", true) => "inkomend",
        ("nl", false) => "uitgaand",
        ("fr", true) => "entrant",
        ("fr", false) => "sortant",
        ("es", true) => "entrante",
        ("es", false) => "saliente",
        ("pt", true) => "recebido",
        ("pt", false) => "enviado",
        ("it", true) => "in entrata",
        ("it", false) => "in uscita",
        ("fi", true) => "saapuva",
        ("fi", false) => "lähtevä",
        ("tr", true) => "gelen",
        ("tr", false) => "giden",
        (_, true) => "incoming",
        (_, false) => "outgoing",
    }
}

pub fn schedules_saved(lang: &str, count: usize) -> String {
    match normalize(lang) {
        "de" => format!("{count} Wiederholungen gespeichert"),
        "nl" => format!("{count} herhalingen opgeslagen"),
        "fr" => format!("{count} répétitions enregistrées"),
        "es" => format!("{count} repeticiones guardadas"),
        "pt" => format!("{count} repetições salvas"),
        "it" => format!("{count} ripetizioni salvate"),
        "fi" => format!("{count} toistoa tallennettu"),
        "tr" => format!("{count} tekrar kaydedildi"),
        _ => format!("Saved {count} repeats"),
    }
}

pub fn schedules_loaded(lang: &str, count: usize) -> String {
    match normalize(lang) {
        "de" => format!("{count} Wiederholungen geladen"),
        "nl" => format!("{count} herhalingen geladen"),
        "fr" => format!("{count} répétitions chargées"),
        "es" => format!("{count} repeticiones cargadas"),
        "pt" => format!("{count} repetições carregadas"),
        "it" => format!("{count} ripetizioni caricate"),
        "fi" => format!("{count} toistoa ladattu"),
        "tr" => format!("{count} tekrar yüklendi"),
        _ => format!("Loaded {count} repeats"),
    }
}

pub fn schedules_save_failed(lang: &str, error: &str) -> String {
    match normalize(lang) {
        "de" => format!("Wiederholungen konnten nicht gespeichert werden: {error}"),
        "nl" => format!("Herhalingen konden niet worden opgeslagen: {error}"),
        "fr" => format!("Impossible d'enregistrer les répétitions : {error}"),
        "es" => format!("No se pudieron guardar las repeticiones: {error}"),
        "pt" => format!("Não foi possível salvar as repetições: {error}"),
        "it" => format!("Impossibile salvare le ripetizioni: {error}"),
        "fi" => format!("Toistoja ei voitu tallentaa: {error}"),
        "tr" => format!("Tekrarlar kaydedilemedi: {error}"),
        _ => format!("Could not save repeats: {error}"),
    }
}

pub fn schedules_load_failed(lang: &str, error: &str) -> String {
    match normalize(lang) {
        "de" => format!("Wiederholungen konnten nicht geladen werden: {error}"),
        "nl" => format!("Herhalingen konden niet worden geladen: {error}"),
        "fr" => format!("Impossible de charger les répétitions : {error}"),
        "es" => format!("No se pudieron cargar las repeticiones: {error}"),
        "pt" => format!("Não foi possível carregar as repetições: {error}"),
        "it" => format!("Impossibile caricare le ripetizioni: {error}"),
        "fi" => format!("Toistoja ei voitu ladata: {error}"),
        "tr" => format!("Tekrarlar yüklenemedi: {error}"),
        _ => format!("Could not load repeats: {error}"),
    }
}

pub fn repeat_started(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Wiederholung gestartet",
        "nl" => "Herhaling gestart",
        "fr" => "Répétition démarrée",
        "es" => "Repetición iniciada",
        "pt" => "Repetição iniciada",
        "it" => "Ripetizione avviata",
        "fi" => "Toisto käynnistetty",
        "tr" => "Tekrar başlatıldı",
        _ => "Repeat started",
    }
}

pub fn socks_host_missing(lang: &str) -> &'static str {
    match normalize(lang) {
        "de" => "Für SOCKS5 fehlt die Serveradresse. Trage sie in den Einstellungen ein oder schalte SOCKS5 aus.",
        "nl" => "Het SOCKS5-serveradres ontbreekt. Vul het in bij de instellingen of zet SOCKS5 uit.",
        "fr" => "L'adresse du serveur SOCKS5 manque. Saisissez-la dans les paramètres ou désactivez SOCKS5.",
        "es" => "Falta la dirección del servidor SOCKS5. Indícala en los ajustes o desactiva SOCKS5.",
        "pt" => "Falta o endereço do servidor SOCKS5. Informe-o nas configurações ou desative o SOCKS5.",
        "it" => "Manca l'indirizzo del server SOCKS5. Inseriscilo nelle impostazioni o disattiva SOCKS5.",
        "fi" => "SOCKS5-palvelimen osoite puuttuu. Lisää se asetuksiin tai poista SOCKS5 käytöstä.",
        "tr" => "SOCKS5 sunucu adresi eksik. Ayarlardan girin veya SOCKS5'i kapatın.",
        _ => "The SOCKS5 server address is missing. Enter it in the settings or turn SOCKS5 off.",
    }
}

pub fn socks_port_invalid(lang: &str, port: &str) -> String {
    match normalize(lang) {
        "de" => format!("Der SOCKS5-Port „{port}“ ist ungültig. Erlaubt sind 1 bis 65535."),
        "nl" => format!("De SOCKS5-poort '{port}' is ongeldig. Toegestaan is 1 tot 65535."),
        "fr" => format!("Le port SOCKS5 « {port} » n'est pas valide. Valeurs autorisées : 1 à 65535."),
        "es" => format!("El puerto SOCKS5 «{port}» no es válido. Se permite de 1 a 65535."),
        "pt" => format!("A porta SOCKS5 \"{port}\" é inválida. São permitidos valores de 1 a 65535."),
        "it" => format!("La porta SOCKS5 \"{port}\" non è valida. Sono consentiti valori da 1 a 65535."),
        "fi" => format!("SOCKS5-portti \"{port}\" ei kelpaa. Sallitut arvot ovat 1–65535."),
        "tr" => format!("SOCKS5 bağlantı noktası \"{port}\" geçersiz. 1 ile 65535 arası olmalıdır."),
        _ => format!("The SOCKS5 port \"{port}\" is invalid. Use a value from 1 to 65535."),
    }
}
