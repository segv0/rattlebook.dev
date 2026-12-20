import nextra from 'nextra'

const withNextra = nextra({
  search: { codeblocks: false },
  defaultShowCopyCode: true
})

export default withNextra({
  reactStrictMode: true,
  // Static HTML export: every page is written to `out/`, which Pagefind indexes
  // and Vercel (or any static host) serves as-is.
  output: 'export',
  images: { unoptimized: true }
})
