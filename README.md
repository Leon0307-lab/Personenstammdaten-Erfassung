# Personenstammdaten-Erfassung

Lokale Web-App von Avdija IT & Digitalservice. Eine Datei (`index.html`), kein Server, keine externen Bibliotheken.

> **Dieses Repository ist öffentlich. Niemals Sicherungsdateien, PDFs oder echte Personendaten hochladen.**

## Start
1. `index.html` herunterladen und in Chrome, Edge oder Firefox öffnen.
2. Ersten Erfasser anlegen (Mitarbeiternummer, 6-stellige PIN).
3. Unter „Mein Profil“ Daten eintragen und unterschreiben.

Die Datei immer am selben Ort und im selben Browser öffnen: Die Daten hängen am Browser. Regelmäßig unter „System“ sichern.

## Funktionen
- Stammdaten, Passfoto, Ausweis-ID
- Zwei Unterschriftsproben, Fotos beider Hände, zehn Fingerfelder
- Versionen je Person (V01, V02, …) mit Änderungsliste
- Datenblatt und Erfassungsprotokoll je eine A4-Seite mit Code-128-Barcode (PDF über den Druckdialog)

## Grenzen
- Fingerabdruckscanner werden nicht direkt angesteuert: in der Scanner-Software als PNG/JPG/BMP speichern und hochladen.
- Daten sind mit AES-256 verschlüsselt. Eine 6-stellige PIN lässt sich bei Zugriff auf die Dateien jedoch durch Ausprobieren knacken. Gerät zusätzlich verschlüsseln (BitLocker/FileVault).
- Fingerabdrücke sind biometrische Daten (Art. 9 DSGVO). Vor echtem Einsatz Rechtsgrundlage, Einwilligung und Löschfristen klären.

## Entwicklung
Quellen in `src/`, danach `python3 src/build.py`.
