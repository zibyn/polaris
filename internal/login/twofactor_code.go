package login

import (
	"github.com/zibyn/polaris/internal/identity"
)

// errNotOffered is a code factor the second step of this login does not
// offer: not added, its Channel gone, or the first factor's own channel.
const errNotOffered identity.Invalid = "这次登录不能用这种方式完成两步验证"
