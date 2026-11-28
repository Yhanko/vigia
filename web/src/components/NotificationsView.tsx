import { useState } from "react";

export type DeliveryStatus = "pending" | "sent" | "failed" | "suppressed";

// ADR-018 §3.3 & README §7.7: "sent" means accepted by the external provider
// (SMTP/Telegram/WhatsApp), NEVER guaranteed receipt on the user's device.
// The UI MUST display "Enviado" and NEVER "Entregue".
export function formatDeliveryStatusLabel(status: DeliveryStatus): string {
  switch (status) {
    case "pending":
      return "Pendente";
    case "sent":
      return "Enviado";
    case "failed":
      return "Falhado";
    case "suppressed":
      return "Suprimido";
  }
}

export function maskPhoneDisplay(e164: string): string {
  const clean = e164.replace(/\s+/g, "");
  if (clean.length < 7) {
    return "***";
  }
  return `${clean.slice(0, 5)} ••• ••• ${clean.slice(-3)}`;
}

export function NotificationsView({ orgId }: { orgId: string }) {
  const [phoneInput, setPhoneInput] = useState("+244 ");
  const [quietStart, setQuietStart] = useState("22");
  const [quietEnd, setQuietEnd] = useState("07");
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  return (
    <div className="space-y-6">
      {savedNotice && (
        <div
          role="status"
          className="rounded-lg border border-indigo-700 bg-indigo-950/50 p-3 text-sm text-indigo-200"
        >
          {savedNotice}
        </div>
      )}

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">
          Canais de Notificação
        </h2>
        <p className="text-xs text-slate-400">
          Nota: o estado &ldquo;Enviado&rdquo; indica que o alerta foi aceite
          pelo fornecedor externo (Email, Telegram ou WhatsApp), sem garantia de
          recepção no dispositivo.
        </p>

        <div className="grid gap-4 md:grid-cols-3">
          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2">
            <div className="text-sm font-semibold text-white">Email</div>
            <p className="text-xs text-slate-400">
              Canal principal e de recurso automático (Brevo SMTP relay com
              STARTTLS). Activo para todos os membros com email verificado.
            </p>
            <span className="inline-block rounded bg-emerald-950 px-2 py-0.5 text-xs text-emerald-300">
              Activo
            </span>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2">
            <div className="text-sm font-semibold text-white">Telegram</div>
            <p className="text-xs text-slate-400">
              Ligue a sua conta ou grupo através de um token de uso único (10
              min). Envie /stop no Telegram para desligar a qualquer momento.
            </p>
            <button
              type="button"
              onClick={() =>
                setSavedNotice(
                  `Pedido de ligação Telegram preparado para a organização ${orgId || "activa"}.`,
                )
              }
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              Ligar Telegram
            </button>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-2">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold text-white">WhatsApp</span>
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] font-medium text-amber-300">
                Beta
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Opt-in iniciado por si: envie <code>VIGIA &lt;código&gt;</code> a
              partir do seu número. Nunca é o único canal (recurso automático
              para email). Responda PARAR ou STOP para cancelar.
            </p>
            <div className="flex gap-2">
              <input
                type="tel"
                aria-label="Número WhatsApp E.164"
                value={phoneInput}
                onChange={(e) => setPhoneInput(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-white"
              />
              <button
                type="button"
                onClick={() =>
                  setSavedNotice(
                    `Código de verificação WhatsApp gerado para ${maskPhoneDisplay(phoneInput)}.`,
                  )
                }
                className="rounded bg-slate-800 px-3 py-1 text-xs font-medium text-white hover:bg-slate-700"
              >
                Verificar
              </button>
            </div>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">
          Preferências e Horário de Silêncio
        </h2>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <label className="flex items-center gap-2 text-slate-300">
            Início (hora):
            <input
              type="number"
              min={0}
              max={23}
              value={quietStart}
              onChange={(e) => setQuietStart(e.target.value)}
              className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
            />
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            Fim (hora):
            <input
              type="number"
              min={0}
              max={23}
              value={quietEnd}
              onChange={(e) => setQuietEnd(e.target.value)}
              className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-white"
            />
          </label>
          <button
            type="button"
            onClick={() =>
              setSavedNotice(
                `Horário de silêncio guardado: ${quietStart}:00 às ${quietEnd}:00.`,
              )
            }
            className="rounded-lg bg-indigo-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            Guardar preferências
          </button>
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6 space-y-3">
        <h2 className="text-base font-semibold text-white">
          Histórico de Envios
        </h2>
        <div className="grid grid-cols-4 gap-2 text-xs text-slate-400">
          {(["sent", "pending", "suppressed", "failed"] as const).map((st) => (
            <div key={st} className="rounded bg-slate-950 p-3">
              <div className="font-medium text-slate-200">
                {formatDeliveryStatusLabel(st)}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">Estado {st}</div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
