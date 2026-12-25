"use client";

export function FilterChips({ categories, active, onSelect }: {
  categories: { cat: string; count: number }[]; active: string; onSelect: (cat: string) => void;
}) {
  const all = [{ cat: "All", count: 0 }, ...categories, { cat: "High risk", count: 0 }];
  return (
    <div className="seg" role="group" aria-label="Filter targets">
      {all.map(({ cat, count }) => (
        <button key={cat} type="button" aria-pressed={active === cat} data-active={active === cat} onClick={() => onSelect(cat)} className="seg-item">
          {cat}{count > 0 && <span className="ml-1.5 text-xs text-muted">{count}</span>}
        </button>
      ))}
    </div>
  );
}
