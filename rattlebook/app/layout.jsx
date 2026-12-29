import { Footer, Layout, Navbar } from 'nextra-theme-docs'
import { Head } from 'nextra/components'
import { getPageMap } from 'nextra/page-map'
import 'nextra-theme-docs/style.css'
import './globals.css'

const REPO = 'https://github.com/segv0/rattlebook.dev'

export const metadata = {
  title: {
    default: 'Rattlebook',
    template: '%s · Rattlebook'
  },
  description:
    'Unofficial community documentation for Rattle, a Rust-like, dependently typed language whose proofs reach the x86 executable.'
}

const navbar = (
  <Navbar
    logo={<span className="rd-logo">Rattlebook</span>}
    projectLink={REPO}
  />
)

const footer = (
  <Footer>
    <span className="rd-footer">
      Unofficial community docs, not affiliated with Anthropic. Source of truth:{' '}
      <a href="https://github.com/anthropics/rattle" target="_blank" rel="noreferrer">anthropics/rattle</a>.
      {' '}Apache-2.0.
    </span>
  </Footer>
)

export default async function RootLayout({ children }) {
  return (
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <Head color={{ hue: 24, saturation: 80 }} />
      <body>
        <Layout
          navbar={navbar}
          pageMap={await getPageMap()}
          docsRepositoryBase={`${REPO}/tree/main/rattlebook`}
          copyPageButton={false}
          editLink={null}
          feedback={{ content: null }}
          sidebar={{ defaultMenuCollapseLevel: 99, toggleButton: false }}
          toc={{ backToTop: null }}
          footer={footer}
        >
          {children}
        </Layout>
      </body>
    </html>
  )
}
