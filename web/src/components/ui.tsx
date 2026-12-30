import { cloneElement, isValidElement, useEffect, useId, useRef, useState, type ReactElement, type ReactNode } from "react";

export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    applications: <><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 21h8M12 18v3M7 8h4M7 12h7"/></>,
    plan: <><path d="M5 3h10l4 4v14H5z"/><path d="M15 3v5h5M8 12h8M8 16h6"/></>,
    activity: <><path d="M3 12h4l2-7 4 14 2-7h6"/></>,
    deploy: <><path d="M12 3v13M7 8l5-5 5 5M4 14v6h16v-6"/></>,
    settings: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6v.2h-4V21a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1L4.2 17l.1-.1a1.7 1.7 0 0 0 .3-1.9A1.7 1.7 0 0 0 3 14H2.8v-4H3a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9L4.2 7 7 4.2l.1.1A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.6v-.2h4V3a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1L19.8 7l-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.6 1h.2v4H21a1.7 1.7 0 0 0-1.6 1z"/></>,
    plus: <path d="M12 5v14M5 12h14"/>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
    close: <path d="m6 6 12 12M18 6 6 18"/>,
    chevron: <path d="m9 18 6-6-6-6"/>,
    refresh: <><path d="M20 7v5h-5"/><path d="M4 17v-5h5"/><path d="M6.1 8A7 7 0 0 1 18 5l2 2M18 16a7 7 0 0 1-12-1l-2-2"/></>,
    menu: <path d="M4 7h16M4 12h16M4 17h16"/>,
  };
  return <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name]}</svg>;
}

export function Button({ children, tone = "secondary", type = "button", disabled, onClick, title }: {
  children: ReactNode;
  tone?: "primary" | "secondary" | "danger" | "ghost";
  type?: "button" | "submit";
  disabled?: boolean;
  onClick?: () => void;
  title?: string;
}) {
  return <button type={type} className={`button ${tone}`} disabled={disabled} onClick={onClick} title={title}>{children}</button>;
}

export function Status({ tone = "neutral", children }: { tone?: "neutral" | "info" | "success" | "warning" | "danger"; children: ReactNode }) {
  return <span className={`status ${tone}`}>{children}</span>;
}

export function PageHeader({ eyebrow, title, description, actions }: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h1>{title}</h1>{description && <p>{description}</p>}</div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return <div className="state-panel" role="status"><span className="spinner" />{label}</div>;
}

export function ErrorState({ message, retry }: { message: string; retry?: () => void }) {
  return <div className="state-panel error" role="alert"><strong>Unable to load this view</strong><span>{message}</span>{retry && <Button onClick={retry}>Try again</Button>}</div>;
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return <div className="state-panel empty"><strong>{title}</strong>{children && <span>{children}</span>}{action}</div>;
}

export function Modal({ title, children, onClose }: { title: string; children: ReactNode; onClose: () => void }) {
  useEffect(() => {
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [onClose]);
  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <section className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <header><h2>{title}</h2><button className="icon-button" aria-label="Close dialog" onClick={onClose}><Icon name="close" /></button></header>
        {children}
      </section>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  const generatedId = useId();
  const hintId = hint ? `${generatedId}-hint` : undefined;
  const child = isValidElement<{ id?: string; "aria-describedby"?: string }>(children) ? children : null;
  const controlId = child?.props.id || generatedId;
  const describedBy = [child?.props["aria-describedby"], hintId].filter(Boolean).join(" ") || undefined;
  const control = child
    ? cloneElement(child as ReactElement<{ id?: string; "aria-describedby"?: string }>, { id: controlId, "aria-describedby": describedBy })
    : children;

  return (
    <div className="field">
      <label htmlFor={controlId}>{label}</label>
      {control}
      {hint && <small id={hintId}>{hint}</small>}
    </div>
  );
}

export function JsonField({ label, value, onChange, onValidityChange, rows = 8 }: {
  label: string;
  value: unknown;
  onChange: (value: unknown) => void;
  onValidityChange?: (valid: boolean) => void;
  rows?: number;
}) {
  const formatted = value === undefined ? "" : JSON.stringify(value, null, 2);
  const [raw, setRaw] = useState(formatted);
  const [error, setError] = useState("");
  const lastValue = useRef(formatted);
  const focused = useRef(false);

  useEffect(() => {
    if (formatted !== lastValue.current && !focused.current) {
      setRaw(formatted);
      setError("");
      onValidityChange?.(true);
    }
    lastValue.current = formatted;
  }, [formatted, onValidityChange]);

  return (
    <label className="field json-field">
      <span>{label}</span>
      <textarea
        className={`code-input ${error ? "invalid" : ""}`}
        rows={rows}
        spellCheck={false}
        value={raw}
        onFocus={() => { focused.current = true; }}
        onBlur={() => { focused.current = false; }}
        onChange={(event) => {
          const next = event.target.value;
          setRaw(next);
          if (!next.trim()) {
            setError("");
            onValidityChange?.(true);
            onChange(undefined);
            return;
          }
          try {
            const parsed = JSON.parse(next) as unknown;
            setError("");
            onValidityChange?.(true);
            onChange(parsed);
          } catch {
            setError("Invalid JSON. This text can be edited but cannot be saved yet.");
            onValidityChange?.(false);
          }
        }}
      />
      {error && <span className="field-error" role="alert">{error}</span>}
    </label>
  );
}
