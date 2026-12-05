export default function Loading() {
  return (
    <main aria-label="Loading console" aria-busy="true" className="stack">
      <div className="panel content-card">
        <div className="eyebrow">SENTINEL AI</div>
        <h1>Loading workspace…</h1>
      </div>
      <div className="stats">
        {Array.from({ length: 6 }, (_, i) => (
          <div key={i} className="panel h-32 animate-pulse" />
        ))}
      </div>
    </main>
  );
}
