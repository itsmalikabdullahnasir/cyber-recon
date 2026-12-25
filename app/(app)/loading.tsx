/** Shown straight away while the next page loads its data. */
export default function Loading() {
  return (
    <div role="status" aria-label="Loading" className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      <div className="card shimmer h-40 md:col-span-2 xl:col-span-3" />
      {Array.from({ length: 6 }, (_, index) => <div key={index} className="card shimmer h-56" />)}
    </div>
  );
}
