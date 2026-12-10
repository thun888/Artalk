package common

import (
	"encoding/hex"
	"net"
	"strings"

	"github.com/artalkjs/artalk/v2/internal/core"
	"github.com/gofiber/fiber/v2"
)

// 访客密钥的 SHA-256 哈希。哈希可安全地经 postMessage 传给验证码 iframe，
// 但只允许在 /captcha/verify 中采信（见 VerifyKeyForVerify），禁止用于
// LimiterGuard —— 哈希可被转移，采信它等于让持有哈希者跳过验证码。
const GuestHashHeader = "X-Artalk-Guest-Hash"

func GuestHashFromHeader(c *fiber.Ctx) string {
	token := strings.TrimSpace(c.Get(GuestHashHeader))
	if len(token) != 64 {
		return ""
	}
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return ""
	}
	return strings.ToLower(hex.EncodeToString(raw))
}

// IPv6 隐私扩展会轮换低 64 位，/64 前缀对同一用户稳定；
// IPv4 保持原值（按网段聚合会让共享地址的用户互相继承验证状态）。
func stableIPKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if parsed.To4() != nil {
		return parsed.String()
	}
	prefix := make(net.IP, net.IPv6len)
	copy(prefix, parsed[:8])
	return prefix.String()
}

func ipVerifyKey(c *fiber.Ctx) string {
	return "ip:" + stableIPKey(c.IP())
}

// 验证码通过状态（ticket）的键控身份，解决 IP 漂移导致的循环验证：
//
//	g:<sha256(secret)>  携带 X-Artalk-Guest 的请求（verify 侧还接受哈希头）
//	ip:<fallback>       其他
//
// 登录态不参与键控：iframe 无法证明登录身份，ticket 不可能按键控到用户；
// 归属判定不受影响（仍走 GuestTokenHash 的互斥约定）。
// 仅验证状态改用此键；操作计数仍按 IP，保持反滥用保守性。
// captcha.verify_key = "ip" 可回退为纯 IP 键控。
func VerifyKey(app *core.App, c *fiber.Ctx) string {
	if strings.EqualFold(app.Conf().Captcha.VerifyKey, "ip") {
		return ipVerifyKey(c)
	}
	if hash := GuestSecretHash(c); hash != "" {
		return "g:" + hash
	}
	return ipVerifyKey(c)
}

// 仅供 /captcha/verify 使用：额外采信 iframe 经 postMessage 收到的哈希头，
// 使 ticket 落在与宿主页面携带真实密钥的请求相同的键上。
// 哈希可被转移，故只允许在此写入 ticket，LimiterGuard 只认真实密钥。
func VerifyKeyForVerify(app *core.App, c *fiber.Ctx) string {
	if strings.EqualFold(app.Conf().Captcha.VerifyKey, "ip") {
		return ipVerifyKey(c)
	}
	if hash := GuestSecretHash(c); hash != "" {
		return "g:" + hash
	}
	if hash := GuestHashFromHeader(c); hash != "" {
		return "g:" + hash
	}
	return ipVerifyKey(c)
}
