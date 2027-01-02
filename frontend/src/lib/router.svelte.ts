export interface Route {
  pathname: string;
  search: URLSearchParams;
  hash: string;
}

function parseLoc(): Route {
  return {
    pathname: window.location.pathname || '/',
    search: new URLSearchParams(window.location.search),
    hash: window.location.hash,
  };
}

class RouterState {
  route = $state<Route>(parseLoc());

  constructor() {
    window.addEventListener('popstate', () => {
      this.route = parseLoc();
    });
  }

  navigate = (to: string, opts?: { replace?: boolean }) => {
    if (opts?.replace) {
      window.history.replaceState({}, '', to);
    } else {
      window.history.pushState({}, '', to);
    }
    this.route = parseLoc();
  };
}

export const router = new RouterState();
