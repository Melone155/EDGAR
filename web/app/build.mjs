// Build der Weboberfläche mit esbuild (WebAssembly-Variante: keine
// plattformspezifischen Programmdateien nötig).
//
//   node build.mjs          -> dist/ (wird vom Go-Server eingebettet)
//   node build.mjs --watch  -> neu bauen bei Änderungen
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Zufallsquelle im esbuild-Prozess vorab initialisieren (siehe entropy-warmup.cjs).
// Vorwärtsschrägstriche: in NODE_OPTIONS gelten "\" als Escape-Zeichen.
const warmup = fileURLToPath(new URL("./entropy-warmup.cjs", import.meta.url)).replaceAll("\\", "/");
process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS ?? ""} --require "${warmup}"`.trim();
const esbuild = await import("esbuild-wasm");

const watch = process.argv.includes("--watch");
const dist = "dist";

function clean() {
  fs.mkdirSync(dist, { recursive: true });
  for (const f of fs.readdirSync(dist)) if (f !== ".gitkeep") fs.rmSync(path.join(dist, f), { recursive: true, force: true });
}

// index.html mit den (gehashten) Dateinamen schreiben
const writeIndex = {
  name: "index-html",
  setup(build) {
    build.onEnd((result) => {
      if (result.errors.length || !result.metafile) return;
      const outs = Object.entries(result.metafile.outputs);
      const js = outs.find(([f, o]) => o.entryPoint && f.endsWith(".js"))?.[0];
      const css = outs.find(([f]) => f.endsWith(".css"))?.[0];
      const rel = (f) => "/" + path.relative(dist, f).replaceAll("\\", "/");
      const html = `<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>EDGAR</title>
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  ${css ? `<link rel="stylesheet" href="${rel(css)}">` : ""}
</head>
<body>
  <div id="root"></div>
  <script defer src="${rel(js)}"></script>
</body>
</html>
`;
      fs.writeFileSync(path.join(dist, "index.html"), html);
      fs.copyFileSync("src/logo.svg", path.join(dist, "logo.svg"));
      const size = outs.reduce((n, [, o]) => n + o.bytes, 0);
      console.log(`Oberfläche gebaut: ${outs.length} Dateien, ${(size / 1024).toFixed(0)} KB`);
    });
  },
};

clean();
const options = {
  entryPoints: ["src/main.tsx"],
  bundle: true,
  minify: !watch,
  format: "iife", // ein in sich geschlossenes Skript (kein Code-Splitting nötig)
  target: "es2022",
  jsx: "automatic",
  outdir: path.join(dist, "assets"),
  entryNames: "[name]-[hash]",
  assetNames: "[name]-[hash]",
  metafile: true,
  legalComments: "linked", // Lizenzhinweise der Bibliotheken in eigene Datei
  define: { "process.env.NODE_ENV": watch ? '"development"' : '"production"' },
  logLevel: "warning",
  plugins: [writeIndex],
};

if (watch) {
  const ctx = await esbuild.context(options);
  await ctx.watch();
  console.log("beobachte Änderungen …");
} else {
  await esbuild.build(options);
}
