package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

func main() {
	// 示例公钥（实际使用时替换为真实的公钥）
	// 这些是压缩公钥的十六进制表示（33字节，0x02或0x03开头 + 32字节x坐标）
	borrowerPubKeyHex := "0298d76eb0f62643c45f12730b2a1dc01e694bf38b3a7cb7809cb0d5f4feda4f54"
	lenderPubKeyHex := "03c92f376540a31fdd584c317b0eb152728cc2ebe110444aa09679fe996e58a336"
	arbiterPubKeyHex := "03e07c65281d5deadedd8f4aad35cacb30f301c69b9060f9466fd87f3c12e95082"
	// 解析公钥
	borrowerPubKey, _ := hex.DecodeString(borrowerPubKeyHex)
	lenderPubKey, _ := hex.DecodeString(lenderPubKeyHex)
	arbiterPubKey, _ := hex.DecodeString(arbiterPubKeyHex)

	// 示例锁定时间（相对时间锁，以512秒为单位）
	// LockTimeLender: 例如 16537 (约98天)
	// LockTimeBorrower: 例如 17718 (约105天)
	lockTimeLender := uint32(16537)
	lockTimeBorrower := uint32(17718)

	// 示例HashPreimage（32字节）
	hashPreimageHex := "7b460c4d0af178df46a22a7c326b93ec24f051070820d3e887a83b2ee56461ec"
	hashPreimage, _ := hex.DecodeString(hashPreimageHex)

	// 构建脚本
	script := buildLockingScript(
		borrowerPubKey,
		lenderPubKey,
		arbiterPubKey,
		lockTimeLender,
		lockTimeBorrower,
		hashPreimage,
	)

	// 打印脚本（十六进制）
	fmt.Println("=== 锁定脚本 (十六进制) ===")
	fmt.Println(hex.EncodeToString(script))
	fmt.Println()

	// 打印脚本（ASM格式）
	fmt.Println("=== 锁定脚本 (ASM格式) ===")
	asmStr, err := txscript.DisasmString(script)
	if err != nil {
		fmt.Printf("反汇编脚本错误: %v\n", err)
	} else {
		fmt.Println(asmStr)
	}
	fmt.Println()

	// 计算脚本哈希（P2WSH使用SHA256，32字节）
	scriptHashSHA256 := sha256.Sum256(script)

	fmt.Println("=== 脚本哈希 (SHA256) ===")
	fmt.Println(hex.EncodeToString(scriptHashSHA256[:]))
	fmt.Println()

	// 创建P2WSH地址（主网）- 使用你提供的方案
	wsh, err := btcutil.NewAddressWitnessScriptHash(scriptHashSHA256[:], &chaincfg.MainNetParams)
	if err != nil {
		panic(err)
	}

	// 验证地址（解码地址）
	payAddress, err := btcutil.DecodeAddress(wsh.EncodeAddress(), &chaincfg.MainNetParams)
	if err != nil {
		panic(err)
	}

	fmt.Println("=== P2WSH 地址 ===")
	fmt.Println("主网地址:", wsh.EncodeAddress())
	fmt.Printf("地址类型: %T\n", payAddress)
	fmt.Println()

	// 测试网地址
	testWsh, err := btcutil.NewAddressWitnessScriptHash(scriptHashSHA256[:], &chaincfg.TestNet3Params)
	if err != nil {
		panic(err)
	}

	testPayAddress, err := btcutil.DecodeAddress(testWsh.EncodeAddress(), &chaincfg.TestNet3Params)
	if err != nil {
		panic(err)
	}

	fmt.Println("测试网地址:", testWsh.EncodeAddress())
	fmt.Printf("地址类型: %T\n", testPayAddress)
}

// buildLockingScript 构建锁定脚本
func buildLockingScript(
	borrowerPubKey []byte,
	lenderPubKey []byte,
	arbiterPubKey []byte,
	lockTimeLender uint32,
	lockTimeBorrower uint32,
	hashPreimage []byte,
) []byte {
	builder := txscript.NewScriptBuilder()

	// OP_IF
	builder.AddOp(txscript.OP_IF)
	// Borrower's Public Key OP_CHECKSIGVERIFY
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	// Lender's Public Key OP_CHECKSIG
	builder.AddData(lenderPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)

	// OP_ELSE
	builder.AddOp(txscript.OP_ELSE)
	// OP_IF
	builder.AddOp(txscript.OP_IF)
	// Borrower's Public Key OP_CHECKSIGVERIFY
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	// Arbiter's Public Key OP_CHECKSIG
	builder.AddData(arbiterPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)

	// OP_ELSE
	builder.AddOp(txscript.OP_ELSE)
	// OP_IF
	builder.AddOp(txscript.OP_IF)
	// LockTimeLender OP_CHECKSEQUENCEVERIFY OP_DROP
	// 设置相对时间锁类型标志位 (1 << 22) 表示使用512秒单位
	// 注意：不能设置 (1 << 31)，否则会禁用相对时间锁
	lockTimeLenderWithFlag := lockTimeLender | (1 << 22)
	builder.AddInt64(int64(lockTimeLenderWithFlag))
	builder.AddOp(txscript.OP_CHECKSEQUENCEVERIFY)
	builder.AddOp(txscript.OP_DROP)
	// Lender's Public Key OP_CHECKSIGVERIFY
	builder.AddData(lenderPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	// OP_SHA256 <HashPreimage> OP_EQUAL
	builder.AddOp(txscript.OP_SHA256)
	builder.AddData(hashPreimage)
	builder.AddOp(txscript.OP_EQUAL)

	// OP_ELSE
	builder.AddOp(txscript.OP_ELSE)
	// LockTimeBorrower OP_CHECKSEQUENCEVERIFY OP_DROP
	// 设置相对时间锁类型标志位 (1 << 22) 表示使用512秒单位
	// 注意：不能设置 (1 << 31)，否则会禁用相对时间锁
	lockTimeBorrowerWithFlag := lockTimeBorrower | (1 << 22)
	builder.AddInt64(int64(lockTimeBorrowerWithFlag))
	builder.AddOp(txscript.OP_CHECKSEQUENCEVERIFY)
	builder.AddOp(txscript.OP_DROP)
	// Borrower's Public Key OP_CHECKSIG
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)

	// OP_ENDIF (关闭第三个IF)
	builder.AddOp(txscript.OP_ENDIF)
	// OP_ENDIF (关闭第二个IF)
	builder.AddOp(txscript.OP_ENDIF)
	// OP_ENDIF (关闭第一个IF)
	builder.AddOp(txscript.OP_ENDIF)

	script, err := builder.Script()
	if err != nil {
		panic(fmt.Sprintf("构建脚本错误: %v", err))
	}

	return script
}
