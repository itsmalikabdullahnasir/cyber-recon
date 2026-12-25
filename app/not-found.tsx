import Link from "next/link";

export default function NotFound() {
  return (
    <main className="flex min-h-dvh items-center justify-center p-4">
      <section className="card max-w-md px-6 py-12 text-center">
        <h1 className="card-title">This page does not exist</h1>
        <p className="mt-2 text-sm text-muted">The link may be old, or the item was deleted.</p>
        <Link href="/" className="btn btn-accent mt-6">Go to Home</Link>
      </section>
    </main>
  );
}
