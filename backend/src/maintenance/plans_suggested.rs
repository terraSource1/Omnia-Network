// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Session 20a-man part B: the suggested maintenance plans (`GET /api/maintenance/plans/suggested`).
//! None is active until an Admin enables it (`POST /api/maintenance/plans` with `{"suggested": id}`).
//! The checklist comes in the asked language (IT/DE/EN/FR/ES, English otherwise) and is stored as
//! plain text when the plan is created, like a checklist written by hand.
//!
//! Medical devices get no suggestion: their plans live in the biomedical card (`biomed_maintenance`)
//! and are not duplicated here; the answer links that page instead. There is no UPS / battery
//! category in the shared codes, so there is no UPS suggestion.

use super::store::PlanDraft;
use crate::iot::advice::Lang;
use crate::maintenance::codes::DEFAULT_NOTICE_DAYS;

pub struct Suggestion {
    pub id: &'static str,
    pub category: &'static str,
    pub kind: &'static str,
    pub interval_days: i64,
    /// The checklist in IT, DE, EN, FR, ES.
    checklist: [&'static [&'static str]; 5],
}

pub const SUGGESTIONS: [Suggestion; 4] = [
    Suggestion {
        id: "printer_cleaning",
        category: "printer",
        kind: "cleaning",
        interval_days: 90,
        checklist: [
            &["Pulire la testina di stampa e il percorso della carta", "Controllare materiali di consumo e contatori", "Stampare una pagina di prova"],
            &["Druckkopf und Papierweg reinigen", "Verbrauchsmaterial und Zähler prüfen", "Testseite drucken"],
            &["Clean the print head and the paper path", "Check the consumables and the counters", "Print a test page"],
            &["Nettoyer la tête d'impression et le chemin du papier", "Vérifier les consommables et les compteurs", "Imprimer une page de test"],
            &["Limpiar el cabezal de impresión y el recorrido del papel", "Comprobar los consumibles y los contadores", "Imprimir una página de prueba"],
        ],
    },
    Suggestion {
        id: "server_inspection",
        category: "server",
        kind: "inspection",
        interval_days: 30,
        checklist: [
            &["Verificare che i backup siano riusciti e ripristinabili", "Installare gli aggiornamenti in attesa", "Controllare spazio e stato dei dischi"],
            &["Prüfen, ob die Sicherungen gelaufen und wiederherstellbar sind", "Ausstehende Updates installieren", "Speicherplatz und Zustand der Festplatten prüfen"],
            &["Check that the backups ran and can be restored", "Install the pending updates", "Check disk space and disk health"],
            &["Vérifier que les sauvegardes ont réussi et sont restaurables", "Installer les mises à jour en attente", "Vérifier l'espace et l'état des disques"],
            &["Comprobar que las copias de seguridad se hicieron y se pueden restaurar", "Instalar las actualizaciones pendientes", "Comprobar el espacio y el estado de los discos"],
        ],
    },
    Suggestion {
        id: "network_firmware",
        category: "network",
        kind: "preventive",
        interval_days: 180,
        checklist: [
            &["Cercare e installare gli aggiornamenti del firmware", "Salvare una copia della configurazione", "Controllare porte, ventole e log"],
            &["Firmware-Updates suchen und installieren", "Eine Kopie der Konfiguration sichern", "Ports, Lüfter und Protokolle prüfen"],
            &["Look for firmware updates and install them", "Save a copy of the configuration", "Check ports, fans and logs"],
            &["Rechercher et installer les mises à jour du firmware", "Sauvegarder une copie de la configuration", "Vérifier les ports, les ventilateurs et les journaux"],
            &["Buscar e instalar las actualizaciones del firmware", "Guardar una copia de la configuración", "Comprobar puertos, ventiladores y registros"],
        ],
    },
    Suggestion {
        id: "computer_preventive",
        category: "computer",
        kind: "preventive",
        interval_days: 180,
        checklist: [
            &["Installare gli aggiornamenti in attesa", "Controllare spazio e stato del disco", "Pulire ventole e prese d'aria"],
            &["Ausstehende Updates installieren", "Speicherplatz und Zustand der Festplatte prüfen", "Lüfter und Lüftungsöffnungen reinigen"],
            &["Install the pending updates", "Check disk space and disk health", "Clean the fans and the vents"],
            &["Installer les mises à jour en attente", "Vérifier l'espace et l'état du disque", "Nettoyer les ventilateurs et les aérations"],
            &["Instalar las actualizaciones pendientes", "Comprobar el espacio y el estado del disco", "Limpiar los ventiladores y las rejillas"],
        ],
    },
];

fn index(lang: Lang) -> usize {
    match lang {
        Lang::It => 0,
        Lang::De => 1,
        Lang::En => 2,
        Lang::Fr => 3,
        Lang::Es => 4,
    }
}

pub fn find(id: &str) -> Option<&'static Suggestion> {
    SUGGESTIONS.iter().find(|s| s.id == id)
}

impl Suggestion {
    pub fn checklist(&self, lang: Lang) -> Vec<String> {
        self.checklist[index(lang)].iter().map(|s| s.to_string()).collect()
    }

    /// The plan this suggestion creates (active).
    pub fn draft(&self, lang: Lang) -> PlanDraft {
        PlanDraft {
            scope_kind: "category".into(),
            scope_value: self.category.into(),
            kind: self.kind.into(),
            interval_days: self.interval_days,
            notice_days: DEFAULT_NOTICE_DAYS,
            checklist: self.checklist(lang),
            active: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_suggestion_is_a_valid_plan_in_every_language() {
        for s in &SUGGESTIONS {
            for lang in [Lang::It, Lang::De, Lang::En, Lang::Fr, Lang::Es] {
                let d = s.draft(lang);
                let body = serde_json::json!({ "scope_kind": d.scope_kind, "scope_value": d.scope_value, "kind": d.kind, "interval_days": d.interval_days, "checklist": d.checklist });
                assert_eq!(super::super::store::parse_draft(&body, None).unwrap(), d, "{} {lang:?}", s.id);
                assert_eq!(d.checklist.len(), s.checklist[2].len());
            }
        }
        assert!(SUGGESTIONS.iter().all(|s| s.category != "medical"), "biomedical plans are not duplicated");
    }
}
