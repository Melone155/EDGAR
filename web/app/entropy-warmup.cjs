// Wird per NODE_OPTIONS=--require in den esbuild-wasm-Prozess geladen.
//
// Hintergrund: esbuild-wasm löscht beim Start fast alle Umgebungsvariablen
// (Workaround für golang/go#49011). Unter Windows braucht OpenSSL (Node 26)
// aber SystemRoot, um seine Zufallsquelle beim ersten Gebrauch zu
// initialisieren -> "entropy source strength too weak". Wir initialisieren
// die Zufallsquelle deshalb einmal vorab, solange SystemRoot noch gesetzt ist.
require("node:crypto").getRandomValues(new Uint8Array(16));
