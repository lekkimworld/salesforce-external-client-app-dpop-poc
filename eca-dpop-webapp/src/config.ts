function required(name: string): string {
  const v = process.env[name]?.trim();
  if (!v) {
    console.error(`Missing ${name}. Copy .env.example to .env and fill it in.`);
    process.exit(1);
  }
  return v;
}

const port = Number(process.env.PORT || 8080);

export const config = {
  loginUrl: required("SF_LOGIN_URL").replace(/\/+$/, ""),
  clientId: required("SF_CLIENT_ID"),
  clientSecret: process.env.SF_CLIENT_SECRET?.trim() || "",
  scope: process.env.SF_SCOPE?.trim() || "api refresh_token",
  port,
  redirectUri: `http://localhost:${port}/callback`,
  apiVersion: process.env.SF_API_VERSION?.trim() || "v63.0",
  useDpop: (process.env.USE_DPOP ?? "true").toLowerCase() !== "false",
};
