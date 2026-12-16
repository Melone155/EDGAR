// Software-Kiosk verwalten: Einträge, Kategorien, Erscheinungsbild, Vorschau.
import { useMemo, useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { createColumnHelper } from "@tanstack/react-table";
import { Plus, Trash2, Upload } from "lucide-react";
import { api, get, type KioskBranding, type KioskCatalog, type KioskCategory, type KioskItem, type KioskOverview, type Task } from "../api";
import { fmtTime } from "../format";
import { DataGrid } from "../grid";
import { KioskIcon, iconLabels, readImage } from "../kioskIcons";
import { formatParams, parseParams } from "../run";
import { Badge, Card, Empty, ErrorBox, Field, Modal, PageHeader, Spinner, platformLabel } from "../ui";

type Tab = "eintraege" | "kategorien" | "erscheinungsbild" | "vorschau";

export function Kiosk() {
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const tab = (params.get("tab") as Tab) || "eintraege";
  const q = useQuery({ queryKey: ["kiosk"], queryFn: () => get<KioskOverview>("/api/v1/kiosk") });
  const tasks = useQuery({ queryKey: ["tasks"], queryFn: () => get<{ items: Task[] }>("/api/v1/tasks").then((r) => r.items) });
  const [editItem, setEditItem] = useState<Partial<KioskItem> | null>(null);
  const [editCat, setEditCat] = useState<Partial<KioskCategory> | null>(null);
  const [notice, setNotice] = useState("");
  const reload = () => qc.invalidateQueries({ queryKey: ["kiosk"] });

  if (q.isLoading) return <Spinner />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const { categories, items, branding, icons } = q.data;
  const catName = (id: string) => categories.find((c) => c.id === id)?.nameDe ?? "–";
  const hidden = items.filter((i) => i.enabled && !i.releasedVersion).length;

  const tabs: [Tab, string, number?][] = [["eintraege", "Einträge", items.length], ["kategorien", "Kategorien", categories.length], ["erscheinungsbild", "Erscheinungsbild"], ["vorschau", "Vorschau"]];
  return (
    <>
      <PageHeader title="Software-Kiosk" subtitle="Mitarbeiter starten freigegebene Aufgaben selbst – ohne Adminrechte und ohne Anmeldung"
        actions={<>
          <button type="button" onClick={() => setEditCat({ nameDe: "", nameEn: "", sort: (categories.at(-1)?.sort ?? 0) + 10 })}><Plus size={15} /> Kategorie</button>
          <button type="button" className="primary" disabled={!categories.length} title={categories.length ? "" : "Zuerst eine Kategorie anlegen"}
            onClick={() => setEditItem({ enabled: true, icon: "box", params: {}, categoryId: categories[0]?.id, sort: (items.at(-1)?.sort ?? 0) + 10 })}><Plus size={15} /> Eintrag</button>
        </>} />
      {notice && <div className="notice">{notice}</div>}
      {hidden > 0 && <div className="notice warn-notice">{hidden} aktive(r) Eintrag/Einträge erscheinen nicht im Kiosk, weil die Aufgabe keine freigegebene Version hat.</div>}
      <nav className="tabs" role="tablist">
        {tabs.map(([key, label, n]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} className={tab === key ? "tab active" : "tab"}
            onClick={() => setParams(key === "eintraege" ? {} : { tab: key }, { replace: true })}>
            {label}{n !== undefined && <span className="tab-count">{n}</span>}
          </button>
        ))}
      </nav>

      {tab === "eintraege" && (categories.length === 0
        ? <Card><Empty>Noch keine Kategorien. Legen Sie zuerst eine Kategorie an (z. B. „Büro“, „Drucker“, „Hilfsmittel“).</Empty></Card>
        : <Items items={items} catName={catName} onEdit={setEditItem} />)}
      {tab === "kategorien" && <Categories categories={categories} onEdit={setEditCat} onChanged={reload} />}
      {tab === "erscheinungsbild" && <BrandingForm branding={branding} onSaved={() => { setNotice("Erscheinungsbild gespeichert – die Kiosk-Apps übernehmen es in wenigen Sekunden."); reload(); }} />}
      {tab === "vorschau" && <Preview />}

      {editItem && <ItemEditor item={editItem} categories={categories} tasks={tasks.data ?? []} icons={icons}
        onClose={() => setEditItem(null)} onSaved={(m) => { setEditItem(null); setNotice(m); reload(); }} />}
      {editCat && <CategoryEditor cat={editCat} onClose={() => setEditCat(null)} onSaved={(m) => { setEditCat(null); setNotice(m); reload(); }} />}
    </>
  );
}

function Items({ items, catName, onEdit }: { items: KioskItem[]; catName: (id: string) => string; onEdit: (i: KioskItem) => void }) {
  const columns = useMemo(() => {
    const col = createColumnHelper<KioskItem>();
    return [
      col.accessor("nameDe", {
        header: "Eintrag", enableGrouping: false,
        cell: (c) => (
          <button type="button" className="link kiosk-name" onClick={() => onEdit(c.row.original)}>
            <span className="kiosk-icon"><KioskIcon icon={c.row.original.icon} size={20} /></span>
            <span><strong>{c.getValue()}</strong>{c.row.original.descriptionDe && <span className="muted small cell-sub">{c.row.original.descriptionDe}</span>}</span>
          </button>
        ),
        meta: { label: "Eintrag", filter: "text" },
      }),
      col.accessor((i) => catName(i.categoryId), { id: "category", header: "Kategorie", meta: { label: "Kategorie", filter: "text" } }),
      col.accessor("taskName", {
        header: "Aufgabe", cell: (c) => <><Link to={`/aufgaben/${c.row.original.taskId}`}>{c.getValue()}</Link> {c.row.original.releasedVersion ? <Badge tone="ok">v{c.row.original.releasedVersion}</Badge> : <Badge tone="bad">keine Freigabe</Badge>}</>,
        meta: { label: "Aufgabe", filter: "text" },
      }),
      col.accessor((i) => i.taskPlatforms.map((p) => platformLabel[p]).join(", "), { id: "platforms", header: "Plattformen", meta: { label: "Plattformen", filter: "text" } }),
      col.accessor((i) => (!i.enabled ? "deaktiviert" : i.releasedVersion ? "sichtbar" : "ausgeblendet"), {
        id: "state", header: "Status", filterFn: "equalsString",
        cell: (c) => <Badge tone={c.getValue() === "sichtbar" ? "ok" : c.getValue() === "deaktiviert" ? "" : "warn"}>{c.getValue()}</Badge>,
        meta: { label: "Status", filter: "select", options: ["sichtbar", "ausgeblendet", "deaktiviert"].map((v) => ({ value: v, label: v })) },
      }),
      col.accessor("runs30d", { header: "Starts (30 T.)", enableGrouping: false, meta: { label: "Starts 30 Tage" } }),
      col.accessor("sort", { header: "Reihenfolge", enableGrouping: false, meta: { label: "Reihenfolge" } }),
      col.accessor("updatedAt", { header: "Geändert", enableGrouping: false, cell: (c) => fmtTime(c.getValue()), meta: { label: "Geändert", csv: (i) => fmtTime(i.updatedAt) } }),
    ];
  }, [catName, onEdit]);
  return <DataGrid id="kiosk-items" data={items} columns={columns} getRowId={(i) => i.id} csvName="kiosk-eintraege"
    initialSort={[{ id: "category", desc: false }, { id: "sort", desc: false }]} initialHidden={["updatedAt", "sort"]} empty="Noch keine Einträge." />;
}

function ItemEditor({ item, categories, tasks, icons, onClose, onSaved }: {
  item: Partial<KioskItem>; categories: KioskCategory[]; tasks: Task[]; icons: string[]; onClose: () => void; onSaved: (msg: string) => void;
}) {
  const [it, setIt] = useState<Partial<KioskItem>>(item);
  const [paramText, setParamText] = useState(formatParams(item.params));
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<KioskItem>) => setIt({ ...it, ...p });
  const task = tasks.find((t) => t.id === it.taskId);

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    const body = { ...it, params: parseParams(paramText), sort: Number(it.sort) || 0 };
    try {
      await (it.id ? api("PUT", `/api/v1/kiosk/items/${it.id}`, body) : api("POST", "/api/v1/kiosk/items", body));
      onSaved(`Eintrag „${it.nameDe}“ gespeichert.`);
    } catch (err) { setError(err); setBusy(false); }
  }
  async function remove() {
    if (!window.confirm(`Eintrag „${it.nameDe}“ löschen? Er verschwindet aus allen Kiosk-Apps.`)) return;
    try { await api("DELETE", `/api/v1/kiosk/items/${it.id}`); onSaved(`Eintrag „${it.nameDe}“ gelöscht.`); } catch (err) { setError(err); }
  }
  return (
    <Modal title={it.id ? "Kiosk-Eintrag bearbeiten" : "Kiosk-Eintrag anlegen"} onClose={onClose} wide>
      <form onSubmit={save} className="kiosk-form">
        <div className="form-grid">
          <Field label="Name (deutsch) *"><input name="nameDe" required maxLength={100} value={it.nameDe ?? ""} onChange={(e) => set({ nameDe: e.target.value })} /></Field>
          <Field label="Name (englisch)" hint="leer = deutscher Name"><input name="nameEn" maxLength={100} value={it.nameEn ?? ""} onChange={(e) => set({ nameEn: e.target.value })} /></Field>
          <Field label="Beschreibung (deutsch)"><textarea name="descriptionDe" rows={2} maxLength={1000} value={it.descriptionDe ?? ""} onChange={(e) => set({ descriptionDe: e.target.value })} /></Field>
          <Field label="Beschreibung (englisch)"><textarea name="descriptionEn" rows={2} maxLength={1000} value={it.descriptionEn ?? ""} onChange={(e) => set({ descriptionEn: e.target.value })} /></Field>
          <Field label="Kategorie *">
            <select name="categoryId" value={it.categoryId ?? ""} onChange={(e) => set({ categoryId: e.target.value })}>
              {categories.map((c) => <option key={c.id} value={c.id}>{c.nameDe}</option>)}
            </select>
          </Field>
          <Field label="Aufgabe *" hint={task ? (task.released ? `ausgeführt wird die freigegebene Version v${task.released} · ${task.platforms.map((p) => platformLabel[p]).join(", ")}` : "Achtung: keine freigegebene Version – der Eintrag bleibt im Kiosk ausgeblendet") : "Ausgeführt wird immer die aktuell freigegebene Version"}>
            <select name="taskId" required value={it.taskId ?? ""} onChange={(e) => set({ taskId: e.target.value })}>
              <option value="">— Aufgabe wählen —</option>
              {tasks.map((t) => <option key={t.id} value={t.id}>{t.folder ? `${t.folder}/` : ""}{t.name}{t.released ? "" : " (nicht freigegeben)"}</option>)}
            </select>
          </Field>
        </div>
        <div className="field">
          <span className="field-label">Symbol</span>
          <div className="icon-picker">
            {icons.map((ic) => (
              <button key={ic} type="button" title={iconLabels[ic] ?? ic} aria-label={iconLabels[ic] ?? ic} aria-pressed={it.icon === ic}
                className={it.icon === ic ? "icon-choice selected" : "icon-choice"} onClick={() => set({ icon: ic })}><KioskIcon icon={ic} /></button>
            ))}
            {it.icon?.startsWith("data:") && <span className="icon-choice selected"><KioskIcon icon={it.icon} /></span>}
            <label className="button icon-upload" title="Eigenes Bild (PNG/SVG, bis ca. 70 KB)">
              <Upload size={15} /> Bild
              <input type="file" accept="image/png,image/svg+xml,image/jpeg,image/webp" hidden aria-label="Symbol hochladen"
                onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) readImage(f).then((d) => set({ icon: d })).catch(setError); }} />
            </label>
          </div>
        </div>
        <div className="form-grid">
          <Field label="Parameter" hint="je Zeile NAME=WERT – stehen der Aufgabe als ${NAME} zur Verfügung; Mitarbeiter können sie nicht ändern">
            <textarea name="params" rows={3} value={paramText} onChange={(e) => setParamText(e.target.value)} placeholder="DRUCKER=OG2-Farbe" />
          </Field>
          <div>
            <Field label="Reihenfolge" hint="kleinere Zahl = weiter vorne"><input name="sort" type="number" value={it.sort ?? 0} onChange={(e) => set({ sort: Number(e.target.value) })} /></Field>
            <label className="check"><input type="checkbox" name="enabled" checked={!!it.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> im Kiosk anbieten</label>
          </div>
        </div>
        <ErrorBox error={error} />
        <div className="modal-actions">
          {it.id && <button type="button" className="danger" onClick={remove}><Trash2 size={15} /> Löschen</button>}
          <span className="grow" />
          <button type="button" onClick={onClose}>Abbrechen</button>
          <button type="submit" className="primary" disabled={busy}>Speichern</button>
        </div>
      </form>
    </Modal>
  );
}

function Categories({ categories, onEdit, onChanged }: { categories: KioskCategory[]; onEdit: (c: KioskCategory) => void; onChanged: () => void }) {
  const [error, setError] = useState<unknown>(null);
  async function remove(c: KioskCategory) {
    if (!window.confirm(`Kategorie „${c.nameDe}“ löschen?`)) return;
    setError(null);
    try { await api("DELETE", `/api/v1/kiosk/categories/${c.id}`); onChanged(); } catch (e) { setError(e); }
  }
  return (
    <Card>
      <ErrorBox error={error} />
      {categories.length === 0 ? <Empty>Noch keine Kategorien.</Empty> : (
        <table className="table">
          <thead><tr><th>Reihenfolge</th><th>Name (deutsch)</th><th>Name (englisch)</th><th>Einträge</th><th /></tr></thead>
          <tbody>{categories.map((c) => (
            <tr key={c.id} className="grid-row">
              <td>{c.sort}</td>
              <td><button type="button" className="link" onClick={() => onEdit(c)}><strong>{c.nameDe}</strong></button></td>
              <td>{c.nameEn || <span className="muted">–</span>}</td>
              <td>{c.items}</td>
              <td className="actions">
                <button type="button" className="ghost" onClick={() => onEdit(c)}>Bearbeiten</button>
                <button type="button" className="ghost" disabled={c.items > 0} title={c.items ? "Enthält noch Einträge" : ""} onClick={() => remove(c)}>Löschen</button>
              </td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}

function CategoryEditor({ cat, onClose, onSaved }: { cat: Partial<KioskCategory>; onClose: () => void; onSaved: (msg: string) => void }) {
  const [c, setC] = useState(cat);
  const [error, setError] = useState<unknown>(null);
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const body = { nameDe: c.nameDe, nameEn: c.nameEn, sort: Number(c.sort) || 0 };
    try {
      await (c.id ? api("PUT", `/api/v1/kiosk/categories/${c.id}`, body) : api("POST", "/api/v1/kiosk/categories", body));
      onSaved(`Kategorie „${c.nameDe}“ gespeichert.`);
    } catch (err) { setError(err); }
  }
  return (
    <Modal title={c.id ? "Kategorie bearbeiten" : "Kategorie anlegen"} onClose={onClose}>
      <form onSubmit={save}>
        <Field label="Name (deutsch) *"><input name="catNameDe" required maxLength={100} autoFocus value={c.nameDe ?? ""} onChange={(e) => setC({ ...c, nameDe: e.target.value })} /></Field>
        <Field label="Name (englisch)"><input name="catNameEn" maxLength={100} value={c.nameEn ?? ""} onChange={(e) => setC({ ...c, nameEn: e.target.value })} /></Field>
        <Field label="Reihenfolge" hint="kleinere Zahl = weiter vorne"><input name="catSort" type="number" value={c.sort ?? 0} onChange={(e) => setC({ ...c, sort: Number(e.target.value) })} /></Field>
        <ErrorBox error={error} />
        <div className="modal-actions"><button type="button" onClick={onClose}>Abbrechen</button><button type="submit" className="primary">Speichern</button></div>
      </form>
    </Modal>
  );
}

function BrandingForm({ branding, onSaved }: { branding: KioskBranding; onSaved: () => void }) {
  const [b, setB] = useState<KioskBranding>(branding);
  const [error, setError] = useState<unknown>(null);
  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try { await api("PUT", "/api/v1/kiosk/branding", b); onSaved(); } catch (err) { setError(err); }
  }
  return (
    <div className="grid-2">
      <Card title="Erscheinungsbild">
        <form onSubmit={save}>
          <div className="form-grid">
            <Field label="Titel (deutsch) *"><input name="titleDe" required maxLength={60} value={b.title.de} onChange={(e) => setB({ ...b, title: { ...b.title, de: e.target.value } })} /></Field>
            <Field label="Titel (englisch)"><input name="titleEn" maxLength={60} value={b.title.en} onChange={(e) => setB({ ...b, title: { ...b.title, en: e.target.value } })} /></Field>
            <Field label="Akzentfarbe"><div className="row-inline"><input type="color" aria-label="Farbe wählen" value={b.accentColor} onChange={(e) => setB({ ...b, accentColor: e.target.value })} /><input name="accentColor" value={b.accentColor} maxLength={7} onChange={(e) => setB({ ...b, accentColor: e.target.value })} /></div></Field>
            <Field label="Kürzel" hint="erscheint statt des EDGAR-Logos, wenn kein eigenes Logo hinterlegt ist (bis 3 Zeichen)"><input name="logoText" maxLength={3} value={b.logoText} onChange={(e) => setB({ ...b, logoText: e.target.value })} /></Field>
          </div>
          <div className="field">
            <span className="field-label">Logo</span>
            <div className="row-inline">
              <label className="button"><Upload size={15} /> Logo wählen
                <input type="file" accept="image/png,image/svg+xml,image/jpeg,image/webp" hidden aria-label="Logo hochladen"
                  onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) readImage(f).then((d) => setB({ ...b, logo: d })).catch(setError); }} />
              </label>
              {b.logo && <button type="button" className="ghost" onClick={() => setB({ ...b, logo: "" })}>Logo entfernen</button>}
              <span className="muted small">PNG/SVG, quadratisch, bis ca. 70 KB</span>
            </div>
          </div>
          <div className="form-grid">
            <Field label="Hinweis unten (deutsch)" hint="z. B. „Bei Problemen: IT-Hotline 1234“"><input name="supportDe" maxLength={300} value={b.support.de} onChange={(e) => setB({ ...b, support: { ...b.support, de: e.target.value } })} /></Field>
            <Field label="Hinweis unten (englisch)"><input name="supportEn" maxLength={300} value={b.support.en} onChange={(e) => setB({ ...b, support: { ...b.support, en: e.target.value } })} /></Field>
          </div>
          <ErrorBox error={error} />
          <button type="submit" className="primary">Speichern</button>
        </form>
      </Card>
      <Card title="So sieht es aus">
        <KioskHeader b={b} />
        {b.support.de && <p className="kiosk-support" style={{ ["--k-accent" as string]: b.accentColor }}>{b.support.de}</p>}
      </Card>
    </div>
  );
}

function KioskHeader({ b }: { b: KioskBranding }) {
  return (
    <div className="kiosk-preview-head" style={{ ["--k-accent" as string]: b.accentColor }}>
      {!b.logo && b.logoText ? <span className="kiosk-badge">{b.logoText.slice(0, 3)}</span> : <img src={b.logo || "/logo.svg"} alt="" className="kiosk-logo" />}
      <div><strong>{b.title.de || "Software-Kiosk"}</strong><div className="muted small">Rechner: PC-BEISPIEL</div></div>
    </div>
  );
}

function Preview() {
  const [os, setOs] = useState("windows");
  const q = useQuery({ queryKey: ["kiosk-preview", os], queryFn: () => get<KioskCatalog>(`/api/v1/kiosk/preview?os=${os}`) });
  return (
    <Card title="Vorschau" actions={
      <select aria-label="Plattform der Vorschau" value={os} onChange={(e) => setOs(e.target.value)}>
        {Object.entries(platformLabel).map(([k, v]) => <option key={k} value={k}>{v}-Gerät</option>)}
      </select>}>
      <p className="muted small">So sieht die Kiosk-App auf einem Gerät dieser Plattform aus. Angezeigt werden nur aktive Einträge, deren Aufgabe freigegeben ist und zur Plattform passt.</p>
      {q.isLoading ? <Spinner /> : !q.data ? <ErrorBox error={q.error} /> : (
        <div className="kiosk-preview" style={{ ["--k-accent" as string]: q.data.branding.accentColor }}>
          <KioskHeader b={q.data.branding} />
          {q.data.categories.length === 0 ? <Empty>Für diese Plattform sind keine Einträge sichtbar.</Empty> : q.data.categories.map((c) => (
            <section key={c.id}>
              <h3 className="kiosk-cat">{c.name.de}</h3>
              <div className="kiosk-cards">
                {c.entries.map((e) => (
                  <article key={e.id} className="kiosk-card">
                    <div className="kiosk-card-head"><span className="kiosk-icon"><KioskIcon icon={e.icon} /></span><strong>{e.name.de}</strong></div>
                    <p className="muted small">{e.description.de}</p>
                    <span className="kiosk-start">Starten</span>
                  </article>
                ))}
              </div>
            </section>
          ))}
          {q.data.branding.support.de && <p className="kiosk-support">{q.data.branding.support.de}</p>}
        </div>
      )}
    </Card>
  );
}
