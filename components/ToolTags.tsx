import { toolsOf } from "@/lib/stages";

/** The programs or sources behind a check, as small tags. */
export function ToolTags({ id, className = "" }: { id: string; className?: string }) {
  const { names, builtIn } = toolsOf(id);
  if (!names.length) return null;
  return (
    <span className={`inline-flex flex-wrap items-center gap-1 ${className}`}>
      <span className="sr-only">Tool: </span>
      {names.map((name) => <span key={name} className={`tool-tag ${builtIn ? "tool-tag-own" : ""}`}>{name}</span>)}
    </span>
  );
}
