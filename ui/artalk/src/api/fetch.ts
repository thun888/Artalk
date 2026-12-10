import { ApiOptions } from './options'
import { FetchError } from '@/types'

export const Fetch = async (
  opts: ApiOptions,
  input: string | URL | Request,
  init?: RequestInit,
) => {
  if (init?.signal?.aborted || (opts.isActive && !opts.isActive()))
    throw new DOMException('Request disposed', 'AbortError')
  const apiToken = opts.getApiToken && opts.getApiToken()

  const headers = new Headers({
    Authorization: apiToken ? `Bearer ${apiToken}` : '',
    ...init?.headers,
  })

  if (!headers.get('Authorization')) headers.delete('Authorization')

  // 评论/通知/验证码及受 Limiter 保护的写操作端点需要此能力，
  // 使验证码 ticket 按稳定身份键控（见服务端 common.VerifyKey）。
  // PV、统计、静态资源等请求不携带。
  const url = new URL(input instanceof Request ? input.url : String(input), window.location.href)
  const base = new URL(opts.baseURL, window.location.href)
  const path = url.pathname.slice(base.pathname.replace(/\/$/, '').length)
  if (
    url.origin === base.origin &&
    url.pathname.startsWith(`${base.pathname.replace(/\/$/, '')}/`) &&
    /^(\/comments(?:\/\d+)?|\/notifies(?:\/read)?|\/user(?:\/|$)|\/captcha(?:\/|$)|\/votes(?:\/|$)|\/upload(?:\/|$)|\/auth(?:\/|$)|\/sso(?:\/|$))/.test(
      path,
    )
  ) {
    const create = path === '/comments' && init?.method?.toUpperCase() === 'POST'
    const guest = opts.getGuestToken?.(create)
    if (guest) headers.set('X-Artalk-Guest', guest)
  }

  // 请求操作
  const resp = await fetch(input, {
    ...init,
    headers,
  })

  if (!resp.ok) {
    // Deserialize response body (if it is JSON, otherwise returns `{}`)
    const json: any = (await resp.json().catch(() => {})) || {}
    if (
      init?.signal?.aborted ||
      (opts.isActive && !opts.isActive()) ||
      opts.getApiToken?.() !== apiToken
    )
      throw new DOMException('Request disposed', 'AbortError')

    let retry = false
    opts.handlers &&
      (await opts.handlers.get().reduce(async (promise, item) => {
        await promise
        if (json[item.action] === true) {
          await item.handler(json)
          retry = true
        }
      }, Promise.resolve()))

    if (retry) return Fetch(opts, input, init)
    throw createError(resp.status, json)
  }

  return resp
}

export class FetchException extends Error implements FetchError {
  code: number = 0
  message: string = 'fetch error'
  data?: any
}

function createError(code: number, data: any): FetchException {
  const err = new FetchException()
  err.message = data.msg || data.message || 'fetch error'
  err.code = code
  err.data = data
  console.error(err)
  return err
}
