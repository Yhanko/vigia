import { formatDateTime } from "../utils/format";

// Shared accessible UI primitives for loading, error, empty, status, and local timestamps (README §18.4).

export function LoadingState({
  message = "A carregar…",
}: {
  message?: string;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-300"
    >
      {message}
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-700 bg-rose-950/60 p-4 text-sm text-rose-100"
    >
      <span>{message}</span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-rose-500 bg-rose-900/70 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-800"
        >
          Tentar novamente
        </button>
      )}
    </div>
  );
}

export function EmptyState({ message }: { message: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-6 text-sm text-slate-300">
      {message}
    </div>
  );
}

export function StatusBanner({ message }: { message: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="rounded-lg border border-indigo-700 bg-indigo-950/50 p-3 text-sm text-indigo-100"
    >
      {message}
    </div>
  );
}

export function LocalDateTime({
  iso,
  className,
}: {
  iso: string;
  className?: string;
}) {
  return (
    <time dateTime={iso} title={iso} className={className}>
      {formatDateTime(iso)}
    </time>
  );
}
