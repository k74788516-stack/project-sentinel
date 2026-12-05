"use client";
export default function ErrorView({ reset }: { reset: () => void }) {
  return (
    <main>
      <section className="panel content-card" role="alert">
        <div className="eyebrow">SENTINEL AI</div>
        <h2>The console could not load</h2>
        <p>No infrastructure action was taken. Retry to reload this view.</p>
        <button className="primary" onClick={reset}>
          Retry console
        </button>
      </section>
    </main>
  );
}
