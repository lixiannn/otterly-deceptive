import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export interface AppLocation {
  pathname: string;
  search: string;
}

interface RouterValue extends AppLocation {
  navigate: (to: string, options?: { replace?: boolean }) => void;
}

const RouterContext = createContext<RouterValue | null>(null);

function currentLocation(): AppLocation {
  return { pathname: window.location.pathname, search: window.location.search };
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const [location, setLocation] = useState(currentLocation);

  useEffect(() => {
    const changed = () => setLocation(currentLocation());
    window.addEventListener("popstate", changed);
    return () => window.removeEventListener("popstate", changed);
  }, []);

  const value = useMemo<RouterValue>(() => ({
    ...location,
    navigate(to, options) {
      if (options?.replace) window.history.replaceState(null, "", to);
      else window.history.pushState(null, "", to);
      setLocation(currentLocation());
    },
  }), [location]);

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterValue {
  const value = useContext(RouterContext);
  if (!value) throw new Error("useRouter must be used inside RouterProvider");
  return value;
}

export function Link({ to, className, children, onClick }: {
  to: string;
  className?: string;
  children: ReactNode;
  onClick?: () => void;
}) {
  const router = useRouter();
  return (
    <a
      href={to}
      className={className}
      onClick={(event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
        event.preventDefault();
        onClick?.();
        router.navigate(to);
      }}
    >
      {children}
    </a>
  );
}

export function appRoute(pathname: string): { name: "applications" | "onboarding" | "plans" | "activity" | "deployments" | "settings"; id?: string } {
  if (pathname === "/applications/new") return { name: "onboarding" };
  const match = pathname.match(/^\/applications\/([^/]+)\/(plans|deployments|settings)$/);
  if (match) {
    const page = match[2] as "plans" | "deployments" | "settings";
    return { name: page, id: decodeURIComponent(match[1]) };
  }
  if (pathname === "/activity") return { name: "activity" };
  return { name: "applications" };
}
