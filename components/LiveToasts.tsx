import { Icon } from "@/components/ui/Icon";
import type { Toast } from "@/lib/useDashboard";

export function LiveToasts({ toasts }: { toasts: Toast[] }) {
  return (
    <div role="status" className="fixed bottom-24 right-4 z-50 flex max-w-[calc(100vw-2rem)] flex-col gap-2 md:bottom-6 md:right-6">
      {toasts.map((toast) => (
        <div key={toast.id} className="card animate-slide-in flex items-center gap-3 rounded-2xl px-4 py-3 text-sm">
          <Icon name={toast.kind === "ok" ? "check" : "x"} size={16} strokeWidth={2.2} className={toast.kind === "ok" ? "text-success" : "text-danger"} />
          <span className="min-w-0 truncate">{toast.text}</span>
        </div>
      ))}
    </div>
  );
}
