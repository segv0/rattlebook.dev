# Rattlebook

Unofficial, community-written documentation for **Rattle**, the Rust-like, dependently typed language whose proofs reach the x86-64 executable.

> Not affiliated with or endorsed by Anthropic. The source of truth is [anthropics/rattle](https://github.com/anthropics/rattle). Rattle is a research preview and is not for production.

Built with [Next.js](https://nextjs.org) + [Nextra 4](https://nextra.site), with full-text search via Pagefind. Ready to deploy on Vercel.

## Develop

```bash
npm install
npm run dev      # http://localhost:3000
npm run build    # production build + search index (postbuild runs pagefind)
```

Each page is `app/<section>/<page>/page.mdx`. Sidebar order is set by `_meta.js` in each folder.

## Deploy on Vercel

1. Push this folder to a GitHub repository.
2. If the repository is not `segv0/rattlebook.dev`, change `REPO` in `app/layout.jsx`.
3. On vercel.com: **Add New → Project → Import** the repository. The Next.js preset is detected automatically. No settings need changing.
4. Optional: **Settings → Domains** to attach a custom domain.

Or from the CLI: `npx vercel` (preview) and `npx vercel --prod`.

## Contributing

See `content/contributing.mdx`. In short: link claims to upstream, mark goals as goals, paraphrase, stay clearly unofficial, and don't invent syntax.

## License

Apache-2.0. Code snippets from anthropics/rattle are © 2026 Anthropic PBC under Apache-2.0.
