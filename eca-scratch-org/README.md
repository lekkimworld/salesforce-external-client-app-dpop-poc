# ECA scratch org project

SFDX source for the External Client App `DpopPoc` used by `../eca-dpop-webapp/`. How the pieces work together is explained in [`../docs/how-dpop-works.md`](../docs/how-dpop-works.md).

## Contents

`force-app/main/default/` holds four files, all named `DpopPoc`:

| File | Purpose |
|---|---|
| `externalClientApps/DpopPoc.eca-meta.xml` | The app: label, contact email (required), distribution state Local |
| `extlClntAppGlobalOauthSets/DpopPoc.ecaGlblOauth-meta.xml` | Callback URL, PKCE, refresh token rotation, DPoP, secret settings |
| `extlClntAppOauthSettings/DpopPoc.ecaOauth-meta.xml` | Scopes `Api, RefreshToken` |
| `extlClntAppOauthPolicies/DpopPoc.ecaOauthPlcy-meta.xml` | Permitted users, refresh token lifetime |

`config/project-scratch-def.json` is the scratch org definition (country US, en_US, so the org is English).

## Deploying

- `sourceApiVersion` must be 68.0 or newer. `isDPopEnabled` is rejected at 62.0. If your deploy tool generates its own `sfdx-project.json` (some do, with an older default), make sure it uses 68.0 or newer.
- **Consumer key and secret are not in these files.** See the next section.
- The callback URL is `http://localhost:8080/callback`. Change both it and `PORT` in `.env` together.

## Setting the consumer key and secret before deployment

Normally Salesforce generates the consumer key and secret when the app is created, and you copy them from Setup afterwards. For External Client Apps you can instead **supply your own values in the metadata on create**. That removes the copy step. Verified 2026-12-11 on a scratch org at API 68.0: the deploy accepted generated values, and the web app logged in with them.

Limits to know:
- **Only on create.** Like the old connected apps, you cannot read the secret back, and changing it later is not done through this field. If you lose it, delete the app and deploy again, or rotate in Setup.
- **Never in the files in this repository.** The metadata file kept in `force-app/` has no `consumerKey` or `consumerSecret`, so nothing secret is committed. The values exist only in `.env` (gitignored) and in the copy used for the deploy.
- **Throwaway orgs only.** If a tool or assistant passes the file along, the values may end up in logs or transcripts. Fine for a three-day scratch org, not for a real org.

### Steps

1. **Generate the values** (any shell). The key looks like a Salesforce consumer key (`3MVG9` plus 80 characters), the secret is 64 uppercase hex characters:
   ```bash
   KEY="3MVG9$(openssl rand -base64 90 | tr -d '\n=+/' | cut -c1-80)"
   SECRET="$(openssl rand -hex 32 | tr a-f A-F)"
   ```
   Salesforce may not validate the format. These values were accepted, so keep to this shape.
2. **Write them to the app's `.env`** so the web app uses the same values (the file is gitignored; keep it `chmod 600`). `SF_LOGIN_URL` is the org's instance URL, for example `https://<name>.scratch.my.salesforce.com`:
   ```
   SF_CLIENT_ID=<KEY>
   SF_CLIENT_SECRET=<SECRET>
   ```
   `cp ../eca-dpop-webapp/.env.example ../eca-dpop-webapp/.env` first if it does not exist.
3. **Add them to the deploy copy of `DpopPoc.ecaGlblOauth-meta.xml`**, between `callbackUrl` and `externalClientApplication` (element order is alphabetical):
   ```xml
   <callbackUrl>http://localhost:8080/callback</callbackUrl>
   <consumerKey>KEY</consumerKey>
   <consumerSecret>SECRET</consumerSecret>
   <externalClientApplication>DpopPoc</externalClientApplication>
   ```
   Do this on a **copy**, not on the file in `force-app/`:
   - **With the Salesforce CLI on your own machine:** copy the project to a temporary folder, add the two elements there, then `sf project deploy start --source-dir force-app --target-org <alias>`. Delete the temporary folder afterwards.
4. **Dry-run first** (`dryRun: true` or `--dry-run`), then deploy for real.
5. **Check**: start the web app, log in, and the authorize step should accept the key (`client_id`). An unknown key gives `invalid_client_id`, which would mean the org replaced the value.

### If you want to rotate or change the values later

There is no way to read the current ones. Generate new values and redeploy over the existing app (not verified that an update to these two fields is honoured), or delete the app and deploy again.
