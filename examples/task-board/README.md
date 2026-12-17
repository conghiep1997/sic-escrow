# SIC Task Board (Read-Only)

Static, zero-dependency web viewer for tasks on the live **SICEscrow** contract on Base mainnet (`0x6a156bb17046cb941b79ac7691b242163f98a472`).

- **100% static**: Plain HTML, CSS, and JavaScript (`index.html`, `styles.css`, `app.js`). No build step, no backend, no wallet connection, no private keys, and no third-party tracking or CDN scripts.
- **JSON-RPC batching**: Reads contract metadata (`VERSION`, `nextTaskId`, `totalEscrowed`, `feeBps`, `maxTaskAmount`, `maxTotalEscrowed`, `newTasksPaused`, `reviewWindow`, `usdc`, `arbiter`, `feeRecipient`) in one `eth_call` batch and fetches tasks (`getTask(1..nextTaskId-1)`) in chunked batches of up to 25 calls.
- **Configurable public RPC + failover**: Defaults to `https://mainnet.base.org` with automatic fallback to `https://base.llamarpc.com` and `https://1rpc.io/base` on network errors, HTTP 5xx or 429 responses, a chain ID other than Base mainnet, or an incomplete or malformed task batch. Supports entering a custom RPC URL in the UI or via `?rpc=<url>`.
- **Open-task visibility & filtering**: Highlights `Open` claimable tasks visually, supports filtering by any status (or `?status=Open`), search by task ID/address/`specHash`, sorting, BaseScan links, and a full task-details modal.

> **Note on settled task amounts:** `SICEscrow` v0.3.0 zeroes `task.amount` when a task is `Accepted`, `Refunded`, `Resolved`, or `Cancelled`. Terminal tasks therefore report `0.000000 USDC` remaining in escrow on-chain.

## Run locally

Serve the directory with any static HTTP server (or open `index.html` directly in a modern browser):

```bash
cd examples/task-board
python3 -m http.server 8080
```

Then open [http://localhost:8080](http://localhost:8080).

Alternatively, with Node.js:

```bash
npx serve examples/task-board
```

Optional URL parameters:

- `?rpc=https://1rpc.io/base` — preselects an RPC endpoint (must be `https://`, or `http://localhost` / `http://127.0.0.1` for a local Base mainnet fork that reports chain ID 8453).
- `?status=Open` — starts filtered to a specific status (`All`, `Open`, `Assigned`, `Submitted`, `Disputed`, `Accepted`, `Refunded`, `Resolved`, `Cancelled`).

## Deploy to GitHub Pages

All asset paths (`styles.css`, `app.js`) are relative, so the site works at either a custom domain root (`/`) or a repository subpath (`/<repo>/`).

### Option 1: GitHub Actions (deploy `examples/task-board` from this repo)

1. In your GitHub repository, open **Settings → Pages** and set **Source** to **GitHub Actions**.
2. Add a workflow file at `.github/workflows/task-board-pages.yml`:

```yaml
name: Deploy SIC Task Board to GitHub Pages

on:
  push:
    branches: [main]
    paths:
      - "examples/task-board/**"
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: pages
  cancel-in-progress: true

jobs:
  deploy:
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: examples/task-board
      - id: deployment
        uses: actions/deploy-pages@v4
```

### Option 2: Standalone branch or repository

Copy `index.html`, `styles.css`, and `app.js` to the root of a repository (or `gh-pages` branch), then set **Settings → Pages → Deploy from a branch** (`/(root)`).

## Verify against Base mainnet

Check `VERSION()`, `nextTaskId()`, and `getTask(1)` directly with `curl`:

```bash
curl -sS -X POST https://mainnet.base.org \
  -H "Content-Type: application/json" \
  -d '[
    {"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0xffa1ad74"},"latest"]},
    {"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0xfdc3d8d7"},"latest"]},
    {"jsonrpc":"2.0","id":3,"method":"eth_call","params":[{"to":"0x6a156bb17046cb941b79ac7691b242163f98a472","data":"0x1d65e77e0000000000000000000000000000000000000000000000000000000000000001"},"latest"]}
  ]'
```

## License

MIT — see [LICENSE](LICENSE).

## Offline RPC tests

Run the mocked RPC tests from the repository root with Node.js 20.18 or later:

~~~sh
node --test examples/task-board/app.test.cjs
~~~
