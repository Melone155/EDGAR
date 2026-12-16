import { Link } from "react-router-dom";
import { Card, PageHeader } from "../ui";

export function NotFound() {
  return (
    <>
      <PageHeader title="Seite nicht gefunden" />
      <Card>
        <p>Diese Adresse gibt es nicht (mehr).</p>
        <p><Link className="button" to="/">Zur Übersicht</Link></p>
      </Card>
    </>
  );
}
