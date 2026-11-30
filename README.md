# MAR-D GTA6 Pro

An unofficial GTA 6 companion web app: all 61 Story Mode cheats, a D-pad input helper, player accounts, and a one-off Pro upgrade paid through Stripe. Not affiliated with or endorsed by Rockstar Games or Take-Two.

## How it works

- `server.js`: Node 22 + Express. Accounts (email and password, scrypt-hashed), sign-in cookie, up to 3 devices per account, Pro-only progress sync, Stripe Checkout and webhook.
- `public/`: the app page, privacy notice and terms.
- Data is stored in SQLite at `DATA_DIR/mard.db` (default `/data` in Docker). Mount a persistent volume there.
- Pro is unlocked only by a verified Stripe webhook, and is removed again if the payment is fully refunded.

## Environment variables

| Name | Example | Notes |
|---|---|---|
| `APP_URL` | `https://mard.laneai.co.uk` | Required. Used for redirects and to block cross-site requests. |
| `STRIPE_SECRET_KEY` | `sk_live_...` | From Stripe, Developers, API keys. |
| `STRIPE_PRICE_ID` | `price_...` | The one-off £3.99 price. |
| `STRIPE_WEBHOOK_SECRET` | `whsec_...` | From the webhook endpoint you create in Stripe. |
| `PRICE_LABEL` | `£3.99` | Price shown in the app. Must match the Stripe price. |
| `WAS_LABEL` | `£3.99` | Optional crossed-out price for a launch offer. |
| `MAX_DEVICES` | `3` | Devices per account. |

Without the Stripe variables, the app runs normally and shows "Payments open soon".

## Coolify

- Build pack: Dockerfile. Port: 3000.
- Persistent storage: volume mounted at `/data`.
- Stripe webhook URL: `https://mard.laneai.co.uk/api/stripe/webhook`, events `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `charge.refunded`.

## Tests

```
npm install
npm test
```
