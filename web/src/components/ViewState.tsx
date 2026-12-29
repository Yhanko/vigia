// Shared accessible loading, error, and empty states (README §18.4, TASKS 2.8).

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
