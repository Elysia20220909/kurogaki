package passwordhash

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Inputs are generated per run, so the tests carry no credential-shaped literals.
func randomInput() string { return rand.Text() }

func bcryptOf(t *testing.T, input string, cost int) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(input), cost)
	if err != nil {
		t.Fatal(err)
	}
	return string(hash)
}

func currentHeader() string {
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$", current.memoryKiB, current.time, current.threads)
}

func TestHashUsesArgon2idWithCurrentParameters(t *testing.T) {
	input := randomInput()
	hash, err := Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if current.memoryKiB != 19456 || current.time != 2 || current.threads != 1 || current.keyLen != 32 {
		t.Fatalf("parameters changed: %+v (update RFC 0007 and this test together)", current)
	}
	rest, found := strings.CutPrefix(hash, currentHeader())
	if !found {
		t.Fatalf("hash does not start with %q", currentHeader())
	}
	salt, tag, found := strings.Cut(rest, "$")
	if !found || len(salt) != 22 || len(tag) != 43 {
		t.Fatalf("salt has %d characters and tag %d, want 22 and 43", len(salt), len(tag))
	}
	other, err := Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if other == hash {
		t.Fatal("two hashes of one input are equal: the salt is not random")
	}
	if ok, rehash, err := Verify(t.Context(), hash, input); !ok || rehash || err != nil {
		t.Fatalf("own hash: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, rehash, err := Verify(t.Context(), hash, randomInput()); ok || rehash || err != nil {
		t.Fatalf("other input: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

// The vector is the one golang.org/x/crypto/argon2 checks against the reference
// implementation (argon2id, t=2, m=64, p=1, 24-byte tag), so the encoding is
// compared with a value this package did not compute.
func TestArgon2idEncodingKnownAnswer(t *testing.T) {
	const input, salt = "password", "somesalt"
	tag, err := hex.DecodeString(strings.Join([]string{"068d62b2", "6455936a", "a6ebe600", "60b0a658", "70dbfa3d", "df8d41f7"}, ""))
	if err != nil {
		t.Fatal(err)
	}
	want := "$argon2id$v=19$m=64,t=2,p=1$" + "c29tZXNhbHQ" + "$" + base64.RawStdEncoding.EncodeToString(tag)
	weak := params{memoryKiB: 64, time: 2, threads: 1, keyLen: 24}
	if got := argon2idPHC([]byte(input), []byte(salt), weak); got != want {
		t.Fatalf("encoding = %q, want %q", got, want)
	}
	if ok, rehash, err := Verify(t.Context(), want, input); !ok || !rehash || err != nil {
		t.Fatalf("known answer: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, _ := Verify(t.Context(), want, input+"x"); ok {
		t.Fatal("another input was accepted")
	}
}

func TestVerifyAcceptsBcryptAndAsksForRehash(t *testing.T) {
	input := randomInput()
	legacy := bcryptOf(t, input, bcrypt.DefaultCost)
	// bcrypt reads only the first 60 bytes, so a value saved with a trailing
	// newline has always logged in. It must keep doing so.
	for _, stored := range []string{legacy, "$2b$" + strings.TrimPrefix(legacy, "$2a$"), legacy + "\n"} {
		if ok, rehash, err := Verify(t.Context(), stored, input); !ok || !rehash || err != nil {
			t.Errorf("%s: ok=%v rehash=%v err=%v", stored[:4], ok, rehash, err)
		}
		if ok, rehash, err := Verify(t.Context(), stored, randomInput()); ok || rehash || err != nil {
			t.Errorf("%s with another input: ok=%v rehash=%v err=%v", stored[:4], ok, rehash, err)
		}
	}
}

func TestVerifyAsksForRehashOnlyWhenParametersDiffer(t *testing.T) {
	input := randomInput()
	salt := make([]byte, 16)
	rand.Read(salt)
	fewerPasses := current
	fewerPasses.time = 1
	for _, c := range []struct {
		name   string
		params params
		want   bool
	}{{"current", current, false}, {"fewer passes", fewerPasses, true}} {
		stored := argon2idPHC([]byte(input), salt, c.params)
		if ok, rehash, err := Verify(t.Context(), stored, input); !ok || rehash != c.want || err != nil {
			t.Errorf("%s: ok=%v rehash=%v err=%v", c.name, ok, rehash, err)
		}
	}
}

// A value written into the database by someone else must not decide how much
// memory or time a login costs.
func TestVerifyRefusesOversizedParametersWithoutWork(t *testing.T) {
	input := randomInput()
	const saltAndTag = "$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	argon := func(m, tm, p uint64) string {
		return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d", m, tm, p) + saltAndTag
	}
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	longTag := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	tooCostly := bcryptOf(t, input, bcrypt.MinCost)
	tooCostly = tooCostly[:4] + strconv.Itoa(bcryptMaxCost+1) + tooCostly[6:]
	cases := map[string]string{
		"memory above the cap":  argon(maxMemoryKiB+1, 2, 1),
		"memory at uint32 max":  argon(1<<32-1, 2, 1),
		"memory beyond uint32":  argon(1<<32, 2, 1),
		"passes above the cap":  argon(19456, maxTime+1, 1),
		"passes at uint32 max":  argon(19456, 1<<32-1, 1),
		"threads above the cap": argon(19456, 2, maxThreads+1),
		"threads at 255":        argon(19456, 2, 255),
		"zero memory":           argon(0, 2, 1),
		"zero passes":           argon(19456, 0, 1),
		"zero threads":          argon(19456, 2, 0),
		"memory below 8p":       argon(7, 2, 1),
		"long salt":             "$argon2id$v=19$m=19456,t=2,p=1$" + longSalt + "$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"long tag":              "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$" + longTag,
		"bcrypt cost above cap": tooCostly,
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	for name, stored := range cases {
		ok, rehash, err := Verify(t.Context(), stored, input)
		if ok || rehash || !errors.Is(err, ErrUnusableHash) {
			t.Errorf("%s: ok=%v rehash=%v err=%v, want ErrUnusableHash", name, ok, rehash, err)
		}
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("refusing the values allocated %d bytes, want under 1 MiB", allocated)
	}
	if elapsed > time.Second {
		t.Errorf("refusing the values took %v, want no hashing work", elapsed)
	}
}

func TestVerifyFailsClosedOnMalformedHash(t *testing.T) {
	input := randomInput()
	valid, err := Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	header := currentHeader()
	body := strings.TrimPrefix(valid, header)
	legacy := bcryptOf(t, input, bcrypt.MinCost)
	cases := map[string]string{
		"empty":                "",
		"the input itself":     input,
		"unknown scheme":       "$scrypt$" + body,
		"argon2i":              strings.Replace(valid, "$argon2id$", "$argon2i$", 1),
		"other version":        strings.Replace(valid, "v=19", "v=16", 1),
		"missing version":      strings.Replace(valid, "$v=19", "", 1),
		"parameters reordered": "$argon2id$v=19$t=2,m=19456,p=1$" + body,
		"leading zero":         "$argon2id$v=19$m=019456,t=2,p=1$" + body,
		"plus sign":            "$argon2id$v=19$m=+19456,t=2,p=1$" + body,
		"extra parameter":      "$argon2id$v=19$m=19456,t=2,p=1,x=1$" + body,
		"missing tag":          valid[:strings.LastIndex(valid, "$")],
		"empty salt":           header + body[strings.Index(body, "$"):],
		"padded base64":        valid + "=",
		"not base64":           valid[:len(valid)-1] + "!",
		"trailing field":       valid + "$",
		"leading space":        " " + valid,
		"truncated bcrypt":     legacy[:len(legacy)-1],
		"bcrypt bad cost":      legacy[:4] + "xx" + legacy[6:],
	}
	for name, stored := range cases {
		ok, rehash, err := Verify(t.Context(), stored, input)
		if ok || rehash || !errors.Is(err, ErrUnusableHash) {
			t.Errorf("%s: ok=%v rehash=%v err=%v, want ErrUnusableHash", name, ok, rehash, err)
		}
	}
}

func TestInputLengthIsBounded(t *testing.T) {
	atLimit := strings.Repeat("a", MaxPasswordBytes)
	hash, err := Hash(t.Context(), atLimit)
	if err != nil {
		t.Fatalf("input at the limit: %v", err)
	}
	if ok, _, err := Verify(t.Context(), hash, atLimit); !ok || err != nil {
		t.Fatalf("input at the limit: ok=%v err=%v", ok, err)
	}
	if _, err := Hash(t.Context(), atLimit+"a"); err == nil {
		t.Error("Hash accepted an input over the limit")
	}
	// With a tag of the right shape, only the length check can refuse it early.
	if ok, rehash, err := Verify(t.Context(), hash, atLimit+"a"); ok || rehash || err != nil {
		t.Errorf("Verify over the limit: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

// Each Argon2id call holds its memory until it returns, so the number of calls
// in flight is what bounds the memory unauthenticated logins can claim.
func TestHashingWaitsForASlotAndHonoursCancellation(t *testing.T) {
	input := randomInput()
	hash, err := Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if cap(slots) != maxConcurrent {
		t.Fatalf("slots = %d, want %d", cap(slots), maxConcurrent)
	}
	for range maxConcurrent {
		slots <- struct{}{}
	}
	defer func() {
		for range maxConcurrent {
			<-slots
		}
	}()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, _, err := Verify(ctx, hash, input); ok || !errors.Is(err, ErrBusy) {
		t.Errorf("Verify with every slot taken: ok=%v err=%v, want ErrBusy", ok, err)
	}
	if _, err := Hash(ctx, input); !errors.Is(err, ErrBusy) {
		t.Errorf("Hash with every slot taken: err=%v, want ErrBusy", err)
	}
}

// reset-password.sh writes a bcrypt hash with pgcrypto. This keeps its cost
// inside what Verify accepts; the server test with a real pgcrypto covers the rest.
func TestResetScriptHashIsAccepted(t *testing.T) {
	script, err := os.ReadFile("../../../scripts/ops/reset-password.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `crypt(:'newpw', gen_salt('bf', $BCRYPT_COST))`) {
		t.Fatal("reset-password.sh no longer builds the hash this test knows; update the test with it")
	}
	match := regexp.MustCompile(`(?m)^BCRYPT_COST=(\d+)$`).FindSubmatch(script)
	if match == nil {
		t.Fatal("BCRYPT_COST not found in reset-password.sh")
	}
	cost, err := strconv.Atoi(string(match[1]))
	if err != nil || cost < bcrypt.DefaultCost || cost > bcryptMaxCost {
		t.Fatalf("BCRYPT_COST = %s, want %d to %d", match[1], bcrypt.DefaultCost, bcryptMaxCost)
	}
	input := randomInput()
	if ok, rehash, err := Verify(t.Context(), bcryptOf(t, input, cost), input); !ok || !rehash || err != nil {
		t.Fatalf("hash at the script's cost: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

// A login must not wait for a slot as long as its client is willing to: with
// every slot taken, the call gives up after slotWait.
func TestHashingGivesUpAfterSlotWait(t *testing.T) {
	input := randomInput()
	hash, err := Hash(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	for range maxConcurrent {
		slots <- struct{}{}
	}
	defer func() {
		for range maxConcurrent {
			<-slots
		}
	}()
	// The deadline only keeps a version without the bound from hanging the test.
	ctx, cancel := context.WithTimeout(t.Context(), 3*slotWait)
	defer cancel()
	start := time.Now()
	ok, _, err := Verify(ctx, hash, input)
	elapsed := time.Since(start)
	if ok || !errors.Is(err, ErrBusy) {
		t.Fatalf("Verify with every slot taken: ok=%v err=%v, want ErrBusy", ok, err)
	}
	if elapsed < slotWait*9/10 || elapsed > 2*slotWait {
		t.Fatalf("Verify gave up after %v, want about %v", elapsed, slotWait)
	}
	if ctx.Err() != nil {
		t.Fatal("the caller's context ended before the wait did")
	}
}
