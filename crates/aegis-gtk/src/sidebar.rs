use aegis_core::model::Severity;
use gtk::prelude::*;
use gtk4 as gtk;
use std::collections::HashMap;

type Section = (
    &'static str,
    &'static [(&'static str, &'static str, &'static str, &'static str)],
);

const SECTIONS: &[Section] = &[
    (
        "Inicio",
        &[(
            "overview",
            "Resumen",
            "view-grid-symbolic",
            "estado equipo revisar pendientes informe exportar",
        )],
    ),
    (
        "Protección",
        &[
            (
                "activity",
                "Actividad y alertas",
                "view-list-symbolic",
                "eventos alertas avisos notificaciones historial registro incidentes",
            ),
            (
                "edr",
                "Protección en tiempo real",
                "security-high-symbolic",
                "sensores edr amenazas auditd tetragon ebpf bpf landlock kernel selinux reglas",
            ),
            (
                "vaults",
                "Bóvedas",
                "changes-prevent-symbolic",
                "datos cifrado cartera oo7 flatpak",
            ),
        ],
    ),
    (
        "Red",
        &[
            (
                "connections",
                "Conexiones",
                "network-transmit-receive-symbolic",
                "aplicaciones dominios consultas dns trafico internet quien",
            ),
            (
                "dns",
                "DNS y filtrado",
                "network-server-symbolic",
                "blocky dominios anuncios fugas",
            ),
            ("vpn", "VPN", "network-vpn-symbolic", "warp wireguard túnel"),
            (
                "opensnitch",
                "Cortafuegos",
                "security-medium-symbolic",
                "firewall opensnitch conexiones reglas",
            ),
        ],
    ),
    (
        "Sistema",
        &[(
            "system",
            "Sistema",
            "computer-symbolic",
            "servicios systemd arranque firmware bios hardware uefi secure boot plan endurecimiento recomendaciones",
        )],
    ),
];

fn normalize(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| match c {
            'á' => 'a',
            'é' => 'e',
            'í' => 'i',
            'ó' => 'o',
            'ú' | 'ü' => 'u',
            _ => c,
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Sidebar {
    pub rows: HashMap<&'static str, gtk::ListBoxRow>,
    pub titles: HashMap<&'static str, &'static str>,
    pub lists: Vec<gtk::ListBox>,
    badges: HashMap<&'static str, gtk::Label>,
}

impl Sidebar {
    pub fn set_badge(&self, id: &str, count: usize, severity: Severity) {
        let Some(badge) = self.badges.get(id) else {
            return;
        };
        for cls in ["aegis-pill-warn", "aegis-pill-err", "aegis-pill-accent"] {
            badge.remove_css_class(cls);
        }
        if count == 0 {
            badge.set_visible(false);
            return;
        }
        let css = match severity {
            Severity::Critical => "aegis-pill-err",
            Severity::Warn => "aegis-pill-warn",
            _ => "aegis-pill-accent",
        };
        badge.add_css_class(css);
        badge.set_text(&if count > 99 {
            "99+".into()
        } else {
            count.to_string()
        });
        badge.set_visible(true);
    }
}

pub(super) fn build(container: &gtk::Box, search: &gtk::SearchEntry) -> Sidebar {
    let mut sidebar = Sidebar::default();
    let mut groups = Vec::new();
    for &(section, items) in SECTIONS {
        let heading = gtk::Label::new(Some(section));
        heading.set_margin_start(16);
        heading.set_halign(gtk::Align::Start);
        heading.add_css_class("sidebar-section-label");
        container.append(&heading);
        let list = gtk::ListBox::new();
        list.add_css_class("navigation-sidebar");
        list.set_selection_mode(gtk::SelectionMode::Single);
        let mut entries = Vec::new();
        for &(id, label, icon, keywords) in items {
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(id);
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
            line.set_margin_top(6);
            line.set_margin_bottom(6);
            line.set_margin_start(6);
            line.set_margin_end(6);
            line.append(&gtk::Image::from_icon_name(icon));
            let title = gtk::Label::new(Some(label));
            title.set_halign(gtk::Align::Start);
            title.set_hexpand(true);
            title.set_wrap(true);
            line.append(&title);

            let badge = gtk::Label::new(None);
            badge.add_css_class("aegis-pill");
            badge.add_css_class("aegis-sidebar-badge");
            badge.set_valign(gtk::Align::Center);
            badge.set_visible(false);
            line.append(&badge);

            row.set_child(Some(&line));
            list.append(&row);
            entries.push((
                row.clone(),
                normalize(&format!("{section} {label} {keywords}")),
            ));
            sidebar.rows.insert(id, row);
            sidebar.titles.insert(id, label);
            sidebar.badges.insert(id, badge);
        }
        container.append(&list);
        sidebar.lists.push(list.clone());
        groups.push((heading, list, entries));
    }
    let empty = gtk::Label::new(Some("Sin secciones coincidentes"));
    empty.add_css_class("dim-label");
    empty.set_margin_top(24);
    empty.set_visible(false);
    container.append(&empty);
    search.connect_search_changed(move |field| {
        let query = normalize(&field.text());
        let mut any = false;
        for (heading, list, entries) in &groups {
            let mut found = false;
            for (row, terms) in entries {
                let show = query.split_whitespace().all(|word| terms.contains(word));
                row.set_visible(show);
                found |= show;
            }
            heading.set_visible(found);
            list.set_visible(found);
            any |= found;
        }
        empty.set_visible(!any);
    });
    sidebar
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sidebar_routes_are_unique_and_search_ignores_accents() {
        let mut ids = std::collections::HashSet::new();
        for &(_, items) in SECTIONS {
            for &(id, _, _, _) in items {
                assert!(ids.insert(id));
                assert_eq!(crate::navigation::normalize_page_id(id), id);
            }
        }
        assert_eq!(ids.len(), 9);
        assert_eq!(normalize("BÓVEDAS"), "bovedas");
    }
}
