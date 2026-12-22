import { InMemoryWebStorage, UserManager, WebStorageStateStore } from "oidc-client-ts";

let manager: UserManager | undefined;

/** Authorization code flow with PKCE. Tokens stay in memory, so a page reload signs in again silently. */
export async function signIn(): Promise<void> {
  const config = (await (await fetch("/config.json")).json()) as { issuer: string; clientId: string };
  const home = `${location.origin}/`;
  manager = new UserManager({
    authority: config.issuer,
    client_id: config.clientId,
    redirect_uri: home,
    post_logout_redirect_uri: home,
    scope: "openid profile",
    automaticSilentRenew: true,
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    stateStore: new WebStorageStateStore({ store: sessionStorage }),
  });
  if (new URLSearchParams(location.search).has("code")) {
    await manager.signinRedirectCallback();
    history.replaceState(null, "", "/");
    return;
  }
  await manager.signinRedirect();
  await new Promise(() => undefined); // the browser is navigating away
}

export async function accessToken(): Promise<string> {
  let user = await manager?.getUser();
  if (user?.expired) user = await manager?.signinSilent();
  if (!user) throw new Error("Your session has ended. Reload the page to sign in again.");
  return user.access_token;
}

export const signOut = (): Promise<void> => manager?.signoutRedirect() ?? Promise.resolve();
