package server

import (
	"strconv"
	"testing"
	"time"
)

// 規則（#215。README・RFC 0007・CHANGELOG の「残るリスク」が書く動き）: 記録が埋まると、
// まだ記録にない接続元は共有の記録（overflow）で判定される。
//   - 相手が記録を新しく保ち、締め出しが解けるたびに試し続けるあいだは、loginForgetAfter を
//     過ぎても締め出しに期限がない。
//   - 止んだあとも、締め出しが解けて 1 回試すと、パスワードが正しくても（reset しても）
//     共有の記録は消えず、次の利用者はまた締め出される。
//   - 相手の最後の試行から loginForgetAfter が過ぎると、新しい接続元は自分の記録で数えられる。
func TestLoginOverflowLockoutLastsWhileAttackContinues(t *testing.T) {
	var l loginLimiter
	start := time.Unix(1_000_000, 0)
	now := start
	attackerKey := func(i int) string { return "attacker-" + strconv.Itoa(i) }
	for i := range loginMaxTracked {
		if _, ok := l.acquire(attackerKey(i), now); !ok {
			t.Fatalf("filling attempt %d was refused", i+1)
		}
	}
	spare := 0
	attackOverflow := func() {
		spare++
		l.acquire("spare-"+strconv.Itoa(spare), now)
	}
	for range loginFreeAttempts {
		attackOverflow()
	}

	// 攻撃が続くあいだ：記録を 30 分ごとに新しく保ち、共有の記録の締め出しが解けたら、すぐまた試す。
	attackEnd := now.Add(2 * loginForgetAfter)
	lastRefresh := now
	for ; !now.After(attackEnd); now = now.Add(time.Minute) {
		if now.Sub(lastRefresh) >= 30*time.Minute {
			for i := range loginMaxTracked {
				l.acquire(attackerKey(i), now)
			}
			lastRefresh = now
		}
		if _, locked := l.lockedFor("spare-probe", now); !locked {
			attackOverflow()
		}
		if _, locked := l.lockedFor("admin", now); !locked {
			t.Fatalf("admin is not locked out %v after the attack started", now.Sub(start))
		}
	}
	now = attackEnd

	// 止んだあと：締め出しが解けると 1 回は試せるが、成功して reset しても共有の記録は消えない。
	now = now.Add(loginMaxLockout)
	if _, ok := l.acquire("admin", now); !ok {
		t.Fatal("admin was refused after the overflow lockout ended")
	}
	l.reset("admin")
	if _, locked := l.lockedFor("user-2", now); !locked {
		t.Fatal("the next untracked client is not locked out: a success must not clear the shared overflow entry")
	}

	// 相手の最後の試行から loginForgetAfter が過ぎると、新しい接続元は自分の記録で数えられる。
	now = lastRefresh.Add(loginForgetAfter)
	if _, locked := l.lockedFor("late", now); locked {
		t.Fatal("a new client is still locked out once the attacker's entries are forgotten")
	}
	if _, ok := l.acquire("late", now); !ok {
		t.Fatal("a new client was refused once the attacker's entries are forgotten")
	}
	if l.entries["late"] == nil {
		t.Fatal("a new client was not given its own entry once the attacker's entries are forgotten")
	}
}
