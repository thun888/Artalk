import type { ArtalkPlugin } from '@/types'
import { UserManager } from '@/lib/user'

export const UserService: ArtalkPlugin = (ctx) => {
  ctx.provide(
    'user',
    (config) => {
      const user = new UserManager({
        getServer: () => config.get().server,
        onUserChanged: (data) => {
          ctx.trigger('user-changed', data)
        },
      })
      // 提前创建访客密钥，使验证码/投票/上传等请求同样携带稳定身份
      user.getGuestToken(config.get().server, true)
      config.watchConf(['server'], () => {
        user.getData()
        user.getGuestToken(config.get().server, true)
      })
      ctx.on('unmounted', () => user.dispose())
      return user
    },
    ['config'] as const,
  )
}
