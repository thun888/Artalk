import type { ArtalkPlugin } from '@/types'
import { setRedirectTemplate } from '@/lib/link-redirect'

export const Markdown: ArtalkPlugin = (ctx) => {
  ctx.inject('markdown')

  ctx.on('list-load', () => {
    setRedirectTemplate(ctx.getData().getSiteExternalLinkRedirectTemplate() || undefined)
  })
}
