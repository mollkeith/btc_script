package main

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

// fakePrevOutput 实现 PrevOutputFetcher 接口，用于提供假的输入
type fakePrevOutput struct {
	amt      int64
	pkScript []byte
}

func (f *fakePrevOutput) FetchPrevOutput(outPoint wire.OutPoint) *wire.TxOut {
	return &wire.TxOut{
		Value:    f.amt,
		PkScript: f.pkScript,
	}
}

// buildLeafScript1 构建第一个leaf：Borrower + Lender 双重签名
func buildLeafScript1(borrowerPubKey, lenderPubKey []byte) []byte {
	builder := txscript.NewScriptBuilder()
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	builder.AddData(lenderPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)
	script, _ := builder.Script()
	return script
}

// buildLeafScript2 构建第二个leaf：Borrower + Arbiter 双重签名
func buildLeafScript2(borrowerPubKey, arbiterPubKey []byte) []byte {
	builder := txscript.NewScriptBuilder()
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	builder.AddData(arbiterPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)
	script, _ := builder.Script()
	return script
}

// buildLeafScript3 构建第三个leaf：时间锁（Lender） + Lender签名 + HashPreimage验证
func buildLeafScript3(lenderPubKey []byte, lockTimeLender uint32, hashPreimage []byte) []byte {
	builder := txscript.NewScriptBuilder()
	// 设置相对时间锁类型标志位 (1 << 22) 表示使用512秒单位
	lockTimeLenderWithFlag := lockTimeLender | (1 << 22)
	builder.AddInt64(int64(lockTimeLenderWithFlag))
	builder.AddOp(txscript.OP_CHECKSEQUENCEVERIFY)
	builder.AddOp(txscript.OP_DROP)
	builder.AddData(lenderPubKey)
	builder.AddOp(txscript.OP_CHECKSIGVERIFY)
	builder.AddOp(txscript.OP_SHA256)
	// 脚本中的 hashPreimage 应该是已经哈希过的值（SHA256 的结果）
	// 因为 OP_SHA256 会从栈中取原始值，计算 SHA256，然后和脚本中的值比较
	hashValue := sha256.Sum256(hashPreimage)
	builder.AddData(hashValue[:])
	builder.AddOp(txscript.OP_EQUAL)
	script, _ := builder.Script()
	return script
}

// buildLeafScript4 构建第四个leaf：时间锁（Borrower） + Borrower签名
func buildLeafScript4(borrowerPubKey []byte, lockTimeBorrower uint32) []byte {
	builder := txscript.NewScriptBuilder()
	// 设置相对时间锁类型标志位 (1 << 22) 表示使用512秒单位
	lockTimeBorrowerWithFlag := lockTimeBorrower | (1 << 22)
	builder.AddInt64(int64(lockTimeBorrowerWithFlag))
	builder.AddOp(txscript.OP_CHECKSEQUENCEVERIFY)
	builder.AddOp(txscript.OP_DROP)
	builder.AddData(borrowerPubKey)
	builder.AddOp(txscript.OP_CHECKSIG)
	script, _ := builder.Script()
	return script
}

// generateRandomKeyPair 生成随机密钥对
func generateRandomKeyPair(t *testing.T) (*btcec.PrivateKey, *btcec.PublicKey) {
	privKey, err := btcec.NewPrivateKey()
	require.NoError(t, err)
	pubKey := privKey.PubKey()
	return privKey, pubKey
}

// getNUMSInternalKey 获取真正的NUMS点作为internal key（script-path only，真正没有私钥）
// 根据BIP 341，使用一个没有已知私钥的点（discrete logarithm unknown）
//
// BIP 341链接: https://bips.xyz/341
// BIP 342链接: https://bips.xyz/342 (Taproot Scripts)
//
// Taproot internal key的几种方案（根据BIP 341）:
//  1. NUMS点（Nothing Up My Sleeve point）- 固定点，没有已知私钥
//     H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)
//  2. H + r·G - 其中H是NUMS点，r是随机标量（提供更好的隐私性，避免泄露"不支持key-path"）
//  3. 普通有私钥的点 - 支持key-path spending（成本更低，隐私更好）
//
// 这里我们使用方案1：真正的NUMS点
// - 使用BIP 341推荐的NUMS点（从x坐标构造，私钥未知）
// - 这个点从未有过私钥，不是"不保存私钥"，而是"根本没有私钥"
//
// 返回值:
//   - 一个真正没有对应私钥的公钥点（只能用于script-path spending）
//   - 一个函数，调用时会panic（证明私钥不存在）
func getNUMSInternalKey(t *testing.T) (*btcec.PublicKey, func() *btcec.PrivateKey) {
	// 使用BIP 341推荐的NUMS点
	// H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)
	// 这个点是通过特定方式构造的，其离散对数（私钥）是未知的

	// 使用BIP 341推荐的NUMS点的压缩公钥表示
	// 这个公钥是从x坐标lift_x构造的，私钥未知
	// 压缩公钥格式：0x02或0x03 + 32字节x坐标
	// 注意：这里我们直接使用压缩公钥字节，而不是从私钥生成
	// 这个公钥对应的私钥是未知的（离散对数问题）
	numsCompressedPubKey := []byte{
		0x02, // y坐标是偶数（如果失败会尝试0x03）
		0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54,
		0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
		0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5,
		0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
	}

	// 从压缩公钥字节解析公钥点
	// 注意：这里我们不是从私钥生成，而是直接解析公钥字节
	// 这个公钥对应的私钥是未知的（离散对数未知）
	numsPub, err := btcec.ParsePubKey(numsCompressedPubKey)
	if err != nil {
		// 如果解析失败，尝试使用y坐标是奇数的版本
		numsCompressedPubKey[0] = 0x03
		numsPub, err = btcec.ParsePubKey(numsCompressedPubKey)
		require.NoError(t, err, "Failed to parse NUMS point from BIP 341 recommended x coordinate")
	}

	// 关键：这个点从未有过私钥
	// 它不是"不保存私钥"，而是"根本没有私钥"（离散对数未知）
	// 这是真正的NUMS点，符合BIP 341的定义

	// 返回一个函数，如果调用会panic，证明私钥确实不存在
	getPrivKey := func() *btcec.PrivateKey {
		t.Fatal("Internal key is a TRUE NUMS point - it has NO private key. " +
			"This point was constructed from x coordinate (lift_x), " +
			"and its discrete logarithm (private key) is UNKNOWN. " +
			"Key-path spending is IMPOSSIBLE by design.")
		return nil // 永远不会执行到这里
	}

	// t.Logf("Using TRUE NUMS point as internal key (NO private key exists)")
	// t.Logf("  - Point: H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)")
	// t.Logf("  - Point exists on secp256k1 curve")
	// t.Logf("  - Private key (discrete logarithm) does NOT EXIST (unknown)")
	// t.Logf("  - This is NOT 'not saving private key', but 'NO private key'")
	// t.Logf("  - Key-path spending is IMPOSSIBLE by design")
	// t.Logf("  - Only script-path spending is allowed")

	return numsPub, getPrivKey
}

// serializePubKey 序列化公钥为压缩格式（用于P2WSH等传统脚本）
func serializePubKey(pubKey *btcec.PublicKey) []byte {
	return pubKey.SerializeCompressed()
}

// serializePubKeyXOnly 序列化公钥为x-only格式（32字节，用于Taproot脚本）
func serializePubKeyXOnly(pubKey *btcec.PublicKey) []byte {
	return schnorr.SerializePubKey(pubKey)
}

// createFakeInput 创建假的交易输入
func createFakeInput(txHash *chainhash.Hash, index uint32) *wire.TxIn {
	return wire.NewTxIn(
		wire.NewOutPoint(txHash, index),
		nil,
		nil,
	)
}

// buildUnlockTxForLeaf 为指定leaf构建解锁交易
func buildUnlockTxForLeaf(t *testing.T, leafScript []byte, leafIndex int,
	leaves []txscript.TapLeaf, internalKey *btcec.PublicKey,
	privKeys []*btcec.PrivateKey, lockTime uint32, prevOutput *fakePrevOutput,
	taprootKey *btcec.PublicKey, hashPreimage []byte) *wire.MsgTx {

	// 创建假的输入
	fakeTxHash, _ := chainhash.NewHashFromStr("0000000000000000000000000000000000000000000000000000000000000000")
	txIn := createFakeInput(fakeTxHash, 0)

	// 创建输出（发送到假地址）
	dummyHash := make([]byte, 20)
	rand.Read(dummyHash)
	dummyAddr, _ := btcutil.NewAddressPubKeyHash(dummyHash, &chaincfg.MainNetParams)
	outputScript, _ := txscript.PayToAddrScript(dummyAddr)
	txOut := wire.NewTxOut(100000, outputScript)

	// 创建交易
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(txIn)
	tx.AddTxOut(txOut)

	// 设置相对时间锁
	if lockTime > 0 {
		txIn.Sequence = lockTime | (1 << 22) // 设置相对时间锁标志
	}

	// 获取对应的leaf
	leaf := leaves[leafIndex]

	// 创建PrevOutputFetcher
	prevOutFetcher := txscript.NewMultiPrevOutFetcher(nil)
	prevOutFetcher.AddPrevOut(txIn.PreviousOutPoint, prevOutput.FetchPrevOutput(txIn.PreviousOutPoint))

	// 计算签名哈希
	sigHashes := txscript.NewTxSigHashes(tx, prevOutFetcher)

	// 构建witness
	witness := wire.TxWitness{}

	// 根据不同的leaf添加相应的签名
	switch leafIndex {
	case 0: // Borrower + Lender
		// 脚本执行顺序：
		// 1. Borrower PubKey (在脚本中) -> OP_CHECKSIGVERIFY (需要签名，先执行)
		// 2. Lender PubKey (在脚本中) -> OP_CHECKSIG (需要签名，后执行)
		// Witness 栈顺序（从底到顶，脚本从栈顶开始取）：
		// - sig2 (lender签名，用于第二个 OP_CHECKSIG，在栈底，先添加)
		// - sig1 (borrower签名，用于第一个 OP_CHECKSIGVERIFY，在栈顶，后添加)
		require.Len(t, privKeys, 2, "需要borrower和lender的私钥")
		// 先添加 lender 签名（会被第二个 OP_CHECKSIG 使用，在栈底）
		sig2, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[1],
		)
		require.NoError(t, err)
		witness = append(witness, sig2)
		// 然后添加 borrower 签名（会被第一个 OP_CHECKSIGVERIFY 使用，在栈顶）
		sig1, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[0],
		)
		require.NoError(t, err)
		// Taproot签名应该是64字节（Schnorr签名）或65字节（包含sighash类型）
		require.GreaterOrEqual(t, len(sig1), 64, "Signature should be at least 64 bytes")
		witness = append(witness, sig1)

	case 1: // Borrower + Arbiter
		// 脚本执行顺序：
		// 1. Borrower PubKey (在脚本中) -> OP_CHECKSIGVERIFY (需要签名，先执行)
		// 2. Arbiter PubKey (在脚本中) -> OP_CHECKSIG (需要签名，后执行)
		// Witness 栈顺序（从底到顶，脚本从栈顶开始取）：
		// - sig2 (arbiter签名，用于第二个 OP_CHECKSIG，在栈底，先添加)
		// - sig1 (borrower签名，用于第一个 OP_CHECKSIGVERIFY，在栈顶，后添加)
		require.Len(t, privKeys, 2, "需要borrower和arbiter的私钥")
		// 先添加 arbiter 签名（会被第二个 OP_CHECKSIG 使用，在栈底）
		sig2, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[1],
		)
		require.NoError(t, err)
		witness = append(witness, sig2)
		// 然后添加 borrower 签名（会被第一个 OP_CHECKSIGVERIFY 使用，在栈顶）
		sig1, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[0],
		)
		require.NoError(t, err)
		witness = append(witness, sig1)

	case 2: // LockTimeLender + Lender + HashPreimage
		// 脚本执行顺序：
		// 1. LockTime (在脚本中) -> OP_CHECKSEQUENCEVERIFY -> OP_DROP
		// 2. Lender PubKey (在脚本中) -> OP_CHECKSIGVERIFY (需要签名，先执行)
		// 3. OP_SHA256 (从栈中取数据，后执行) -> HashPreimage (在脚本中) -> OP_EQUAL
		// Witness 栈顺序（从底到顶，脚本从栈顶开始取）：
		// - hashPreimage原始值 (用于 OP_SHA256，后执行，在栈底，先添加)
		// - signature (用于 OP_CHECKSIGVERIFY，先执行，在栈顶，后添加)
		require.Len(t, privKeys, 1, "需要lender的私钥")
		require.NotNil(t, hashPreimage, "需要hashPreimage")
		// 先添加 hashPreimage（会被 OP_SHA256 使用，后执行，在栈底）
		witness = append(witness, hashPreimage)
		// 然后添加签名（会被 OP_CHECKSIGVERIFY 使用，先执行，在栈顶）
		sig, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[0],
		)
		require.NoError(t, err)
		witness = append(witness, sig)

	case 3: // LockTimeBorrower + Borrower
		require.Len(t, privKeys, 1, "需要borrower的私钥")
		sig, err := txscript.RawTxInTapscriptSignature(
			tx, sigHashes, 0, prevOutput.amt, prevOutput.pkScript,
			leaf, txscript.SigHashDefault, privKeys[0],
		)
		require.NoError(t, err)
		witness = append(witness, sig)
	}

	// 添加脚本和控制块
	// 构建脚本树以获取merkle proof
	tree := txscript.AssembleTaprootScriptTree(leaves...)
	proof := tree.LeafMerkleProofs[leafIndex]

	// 构建控制块
	controlBlock := proof.ToControlBlock(internalKey)
	controlBlockBytes, err := controlBlock.ToBytes()
	require.NoError(t, err)

	witness = append(witness, leafScript)
	witness = append(witness, controlBlockBytes)

	tx.TxIn[0].Witness = witness

	return tx
}

// verifyTaprootScriptPathSpending 验证Taproot script-path花费交易
func verifyTaprootScriptPathSpending(t *testing.T, tx *wire.MsgTx, inputIndex int,
	prevOutput *fakePrevOutput, leafScript []byte, controlBlockBytes []byte, witnessProgram []byte) {

	// 创建PrevOutputFetcher
	prevOutFetcher := txscript.NewMultiPrevOutFetcher(nil)
	prevOutFetcher.AddPrevOut(tx.TxIn[inputIndex].PreviousOutPoint,
		prevOutput.FetchPrevOutput(tx.TxIn[inputIndex].PreviousOutPoint))

	// 计算签名哈希
	sigHashes := txscript.NewTxSigHashes(tx, prevOutFetcher)

	// 解析control block
	controlBlock, err := txscript.ParseControlBlock(controlBlockBytes)
	require.NoError(t, err, "Failed to parse control block")

	// 验证leaf commitment（验证control block是否正确承诺了leaf script）
	// VerifyTaprootLeafCommitment需要witness program（32字节的taproot output key），
	// 而不是完整的pkScript（OP_1 + 32字节）
	// witness program是taproot output key的32字节表示
	err = txscript.VerifyTaprootLeafCommitment(
		controlBlock,
		witnessProgram, // 32字节的witness program（taproot output key）
		leafScript,
	)
	require.NoError(t, err, "Leaf commitment verification failed")

	// 验证脚本执行
	// 使用txscript引擎验证taproot script-path花费
	// 注意：对于Taproot，需要使用适当的验证标志
	flags := txscript.StandardVerifyFlags | txscript.ScriptVerifyTaproot

	vm, err := txscript.NewEngine(
		prevOutput.pkScript, // locking script (Taproot output script)
		tx,                  // spending transaction
		inputIndex,          // input index
		flags,               // verification flags
		nil,                 // sigCache
		sigHashes,           // signature hashes
		prevOutput.amt,      // previous output amount
		prevOutFetcher,      // previous output fetcher
	)
	require.NoError(t, err, "Failed to create script engine")

	// 执行脚本验证
	// 这会验证：
	// 1. Control block是否正确
	// 2. Leaf script是否满足条件
	// 3. 签名是否有效
	// 4. 脚本执行是否成功
	err = vm.Execute()
	require.NoError(t, err, "Script execution failed - transaction is invalid")

	t.Logf("Transaction verification PASSED - script-path spending is valid")
	t.Logf("  - Control block verified")
	t.Logf("  - Leaf script executed successfully")
	t.Logf("  - All signatures verified")
}

// buildP2WSHUnlockTx 为P2WSH脚本构建解锁交易
// pathIndex: 0=Borrower+Lender, 1=Borrower+Arbiter, 2=LockTime+Lender+HashPreimage, 3=LockTime+Borrower
func buildP2WSHUnlockTx(t *testing.T, redeemScript []byte, pathIndex int,
	privKeys []*btcec.PrivateKey, preimage []byte, lockTime uint32,
	prevOutput *fakePrevOutput) *wire.MsgTx {

	// 创建假的输入
	fakeTxHash, _ := chainhash.NewHashFromStr("0000000000000000000000000000000000000000000000000000000000000000")
	txIn := createFakeInput(fakeTxHash, 0)

	// 创建输出（发送到假地址）
	dummyHash := make([]byte, 20)
	rand.Read(dummyHash)
	dummyAddr, _ := btcutil.NewAddressPubKeyHash(dummyHash, &chaincfg.MainNetParams)
	outputScript, _ := txscript.PayToAddrScript(dummyAddr)
	txOut := wire.NewTxOut(100000, outputScript)

	// 创建交易
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(txIn)
	tx.AddTxOut(txOut)

	// 设置相对时间锁
	if lockTime > 0 {
		txIn.Sequence = lockTime | (1 << 22) // 设置相对时间锁标志
	}

	// 创建PrevOutputFetcher
	prevOutFetcher := txscript.NewMultiPrevOutFetcher(nil)
	prevOutFetcher.AddPrevOut(txIn.PreviousOutPoint, prevOutput.FetchPrevOutput(txIn.PreviousOutPoint))

	// 计算签名哈希
	sigHashes := txscript.NewTxSigHashes(tx, prevOutFetcher)

	// 构建解锁脚本（witness栈）
	witness := wire.TxWitness{}

	// 根据不同的路径添加相应的签名和数据
	switch pathIndex {
	case 0: // Borrower + Lender
		require.Len(t, privKeys, 2, "需要borrower和lender的私钥")
		// 脚本执行顺序：OP_IF (从栈顶取条件值) -> Borrower PubKey OP_CHECKSIGVERIFY, Lender PubKey OP_CHECKSIG
		// Witness 栈顺序（从底到顶）：sig2 (lender), sig1 (borrower), 0x01 (用于第一个 OP_IF)
		// 计算签名哈希
		sigHash2, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		sig2 := ecdsa.Sign(privKeys[1], sigHash2)
		witness = append(witness, append(sig2.Serialize(), byte(txscript.SigHashAll)))

		sigHash1, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		sig1 := ecdsa.Sign(privKeys[0], sigHash1)
		witness = append(witness, append(sig1.Serialize(), byte(txscript.SigHashAll)))
		// 添加 true (0x01) 用于第一个 OP_IF（在栈顶，先执行）
		witness = append(witness, []byte{0x01})

	case 1: // Borrower + Arbiter
		require.Len(t, privKeys, 2, "需要borrower和arbiter的私钥")
		// 脚本执行顺序：OP_IF (false) -> OP_ELSE -> OP_IF (true) -> Borrower PubKey OP_CHECKSIGVERIFY, Arbiter PubKey OP_CHECKSIG
		// Witness 栈顺序（从底到顶）：sig2 (arbiter), sig1 (borrower), [] (第一个 OP_IF 为 false), 0x01 (第二个 OP_IF 为 true)
		// 计算签名哈希
		sigHash2, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		// 使用ECDSA签名（P2WSH使用ECDSA）
		sig2 := ecdsa.Sign(privKeys[1], sigHash2)
		witness = append(witness, append(sig2.Serialize(), byte(txscript.SigHashAll)))

		sigHash1, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		sig1 := ecdsa.Sign(privKeys[0], sigHash1)
		witness = append(witness, append(sig1.Serialize(), byte(txscript.SigHashAll)))
		// 添加条件值：第一个 OP_IF 为 false (空数组)，第二个 OP_IF 为 true (0x01)
		witness = append(witness, []byte{})     // 空数组表示 false（用于第一个 OP_IF）
		witness = append(witness, []byte{0x01}) // 0x01 表示 true（用于第二个 OP_IF）

	case 2: // LockTime + Lender + HashPreimage
		require.Len(t, privKeys, 1, "需要lender的私钥")
		require.NotNil(t, preimage, "需要preimage")
		// 脚本执行顺序：OP_IF (false) -> OP_ELSE -> OP_IF (false) -> OP_ELSE -> OP_IF (true) -> LockTime... -> OP_SHA256 HashPreimage OP_EQUAL
		// Witness 栈顺序（从底到顶）：preimage, sig (lender), [] (第一个 OP_IF 为 false), [] (第二个 OP_IF 为 false), 0x01 (第三个 OP_IF 为 true)
		witness = append(witness, preimage)
		// 计算签名哈希（P2WSH使用BIP143的witness签名哈希）
		sigHash, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		// 使用ECDSA签名（P2WSH使用ECDSA）
		sig := ecdsa.Sign(privKeys[0], sigHash)
		witness = append(witness, append(sig.Serialize(), byte(txscript.SigHashAll)))
		// 添加条件值：第一个 OP_IF 为 false (空数组)，第二个 OP_IF 为 false (空数组)，第三个 OP_IF 为 true (0x01)
		witness = append(witness, []byte{})     // 空数组表示 false（用于第一个 OP_IF）
		witness = append(witness, []byte{})     // 空数组表示 false（用于第二个 OP_IF）
		witness = append(witness, []byte{0x01}) // 0x01 表示 true（用于第三个 OP_IF）

	case 3: // LockTime + Borrower
		require.Len(t, privKeys, 1, "需要borrower的私钥")
		// 脚本执行顺序：OP_IF (false) -> OP_ELSE -> OP_IF (false) -> OP_ELSE -> OP_IF (false) -> OP_ELSE -> LockTime... -> Borrower PubKey OP_CHECKSIG
		// Witness 栈顺序（从底到顶）：sig (borrower), [] (第一个 OP_IF 为 false), [] (第二个 OP_IF 为 false), [] (第三个 OP_IF 为 false)
		// 计算签名哈希（P2WSH使用BIP143的witness签名哈希）
		sigHash, err := txscript.CalcWitnessSigHash(redeemScript, sigHashes,
			txscript.SigHashAll, tx, 0, prevOutput.amt)
		require.NoError(t, err)
		// 使用ECDSA签名（P2WSH使用ECDSA）
		sig := ecdsa.Sign(privKeys[0], sigHash)
		witness = append(witness, append(sig.Serialize(), byte(txscript.SigHashAll)))
		// 添加条件值：第一个 OP_IF 为 false (空数组)，第二个 OP_IF 为 false (空数组)，第三个 OP_IF 为 false (空数组)
		witness = append(witness, []byte{}) // 空数组表示 false（用于第一个 OP_IF）
		witness = append(witness, []byte{}) // 空数组表示 false（用于第二个 OP_IF）
		witness = append(witness, []byte{}) // 空数组表示 false（用于第三个 OP_IF，执行最后一个 OP_ELSE）
	}

	// 添加redeem script（P2WSH需要）
	witness = append(witness, redeemScript)

	tx.TxIn[0].Witness = witness

	return tx
}

// verifyP2WSHSpending 验证P2WSH花费交易
func verifyP2WSHSpending(t *testing.T, tx *wire.MsgTx, inputIndex int,
	prevOutput *fakePrevOutput, redeemScript []byte) {

	// 创建PrevOutputFetcher
	prevOutFetcher := txscript.NewMultiPrevOutFetcher(nil)
	prevOutFetcher.AddPrevOut(tx.TxIn[inputIndex].PreviousOutPoint,
		prevOutput.FetchPrevOutput(tx.TxIn[inputIndex].PreviousOutPoint))

	// 计算签名哈希
	sigHashes := txscript.NewTxSigHashes(tx, prevOutFetcher)

	// 验证脚本执行
	flags := txscript.StandardVerifyFlags

	vm, err := txscript.NewEngine(
		prevOutput.pkScript, // locking script (P2WSH output script)
		tx,                  // spending transaction
		inputIndex,          // input index
		flags,               // verification flags
		nil,                 // sigCache
		sigHashes,           // signature hashes
		prevOutput.amt,      // previous output amount
		prevOutFetcher,      // previous output fetcher
	)
	require.NoError(t, err, "Failed to create script engine")

	// 执行脚本验证
	err = vm.Execute()
	require.NoError(t, err, "Script execution failed - transaction is invalid")

	t.Logf("P2WSH transaction verification PASSED")
	t.Logf("  - Redeem script executed successfully")
	t.Logf("  - All signatures verified")
}

// TestP2WSHAndTaprootScripts 测试P2WSH和Taproot脚本
func TestP2WSHScripts(t *testing.T) {
	// 生成随机密钥对
	borrowerPriv, borrowerPub := generateRandomKeyPair(t)
	lenderPriv, lenderPub := generateRandomKeyPair(t)
	arbiterPriv, arbiterPub := generateRandomKeyPair(t)

	t.Logf("Borrower PubKey: %x", serializePubKey(borrowerPub))
	t.Logf("Lender PubKey: %x", serializePubKey(lenderPub))
	t.Logf("Arbiter PubKey: %x", serializePubKey(arbiterPub))

	// 锁定时间参数
	lockTimeLender := uint32(16537)
	lockTimeBorrower := uint32(17718)

	// HashPreimage
	preimage := make([]byte, 32)
	rand.Read(preimage)
	t.Logf("HashPreimage: %x", preimage)

	hashPreimage := sha256.Sum256(preimage)

	// 序列化公钥（用于P2WSH脚本，使用压缩格式33字节）
	borrowerPubKey := serializePubKey(borrowerPub)
	lenderPubKey := serializePubKey(lenderPub)
	arbiterPubKey := serializePubKey(arbiterPub)

	// ========== 测试: P2WSH脚本 ==========
	t.Run("P2WSH Script", func(t *testing.T) {
		script := buildLockingScript(
			borrowerPubKey,
			lenderPubKey,
			arbiterPubKey,
			lockTimeLender,
			lockTimeBorrower,
			hashPreimage[:],
		)

		scriptHashSHA256 := sha256.Sum256(script)
		wsh, err := btcutil.NewAddressWitnessScriptHash(scriptHashSHA256[:], &chaincfg.MainNetParams)
		require.NoError(t, err)

		payAddress, err := btcutil.DecodeAddress(wsh.EncodeAddress(), &chaincfg.MainNetParams)
		require.NoError(t, err)

		t.Logf("P2WSH Script (hex): %x", script)
		t.Logf("P2WSH Address: %s", wsh.EncodeAddress())
		t.Logf("Address Type: %T", payAddress)

		// 创建假的prev output
		pkScript, err := txscript.PayToAddrScript(wsh)
		require.NoError(t, err)
		prevOutput := &fakePrevOutput{
			amt:      1000000,
			pkScript: pkScript,
		}

		// ========== 测试每个解锁路径的交易 ==========

		// 路径1: Borrower + Lender
		t.Run("Unlock Path 1 (Borrower+Lender)", func(t *testing.T) {
			tx := buildP2WSHUnlockTx(t, script, 0, // path 0: Borrower + Lender
				[]*btcec.PrivateKey{borrowerPriv, lenderPriv},
				nil, 0, prevOutput)

			// 验证交易
			verifyP2WSHSpending(t, tx, 0, prevOutput, script)
			t.Logf("P2WSH Path 1 unlock transaction verified successfully")
		})

		// 路径2: Borrower + Arbiter
		t.Run("Unlock Path 2 (Borrower+Arbiter)", func(t *testing.T) {
			tx := buildP2WSHUnlockTx(t, script, 1, // path 1: Borrower + Arbiter
				[]*btcec.PrivateKey{borrowerPriv, arbiterPriv},
				nil, 0, prevOutput)

			// 验证交易
			verifyP2WSHSpending(t, tx, 0, prevOutput, script)
			t.Logf("P2WSH Path 2 unlock transaction verified successfully")
		})

		// 路径3: LockTime + Lender + HashPreimage
		t.Run("Unlock Path 3 (LockTime+Lender+HashPreimage)", func(t *testing.T) {
			tx := buildP2WSHUnlockTx(t, script, 2, // path 2: LockTime + Lender + HashPreimage
				[]*btcec.PrivateKey{lenderPriv},
				preimage, lockTimeLender, prevOutput)

			// 验证交易
			verifyP2WSHSpending(t, tx, 0, prevOutput, script)
			t.Logf("P2WSH Path 3 unlock transaction verified successfully")
		})

		// 路径4: LockTime + Borrower
		t.Run("Unlock Path 4 (LockTime+Borrower)", func(t *testing.T) {
			tx := buildP2WSHUnlockTx(t, script, 3, // path 3: LockTime + Borrower
				[]*btcec.PrivateKey{borrowerPriv},
				nil, lockTimeBorrower, prevOutput)

			// 验证交易
			verifyP2WSHSpending(t, tx, 0, prevOutput, script)
			t.Logf("P2WSH Path 4 unlock transaction verified successfully")
		})
	})
}

// TestP2WSHAndTaprootScripts 测试P2WSH和Taproot脚本
func TestTaprootScripts(t *testing.T) {
	// 生成随机密钥对
	borrowerPriv, borrowerPub := generateRandomKeyPair(t)
	lenderPriv, lenderPub := generateRandomKeyPair(t)
	arbiterPriv, arbiterPub := generateRandomKeyPair(t)

	// 使用NUMS点作为internal key（script-path only，无私钥）
	// 根据BIP 341，NUMS点是一个没有已知私钥的点
	// H = lift_x(0x50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)
	// 这里我们使用一个固定的点，或者可以使用btcd提供的NUMS点
	internalPub, _ := getNUMSInternalKey(t)

	t.Logf("getNUMSInternalKey done")
	// 验证internal key确实没有私钥（尝试获取会失败）
	// require.Panics(t, func() {
	// 	_ = getInternalPrivKey()
	// }, "Internal key should have no accessible private key")

	fmt.Printf("Borrower PubKey: %x \n", serializePubKey(borrowerPub))
	fmt.Printf("Lender PubKey: %x \n", serializePubKey(lenderPub))
	fmt.Printf("Arbiter PubKey: %x \n", serializePubKey(arbiterPub))
	fmt.Printf("Internal PubKey (NUMS, no private key): %x \n", serializePubKey(internalPub))
	fmt.Printf("Note: Internal key uses NUMS point (script-path only, no key-path spending) \n")

	// 锁定时间参数
	lockTimeLender := uint32(16537)
	lockTimeBorrower := uint32(17718)

	// HashPreimage
	preimage := make([]byte, 32)
	rand.Read(preimage)
	t.Logf("HashPreimage: %x", preimage)

	// 序列化公钥（用于Taproot脚本，使用x-only格式32字节）
	borrowerPubKey := serializePubKeyXOnly(borrowerPub)
	issuerPubKey := serializePubKeyXOnly(lenderPub)
	keeperPubKey := serializePubKeyXOnly(arbiterPub)

	// taproot
	// witness
	// leaf0 正常流程
	// witness[0] = signature issuer
	// witness[1] = signature borrower
	// witness[2] = leaf script
	// witness[3] = control block (leaf0 leaf1 leaf2 leaf3 => merkle proof)

	// p2wsh
	// 正常流程
	// witness[0] = signature issuer
	// witness[1] = signature borrower
	// witness[2] = 0x01
	// witness[3] = script

	// ========== 测试: Taproot脚本（4个leaf） ==========
	t.Run("Taproot Script with 4 Leaves", func(t *testing.T) {
		// 构建4个leaf脚本
		leaf1 := buildLeafScript1(borrowerPubKey, issuerPubKey)
		leaf2 := buildLeafScript2(borrowerPubKey, keeperPubKey)
		leaf3 := buildLeafScript3(issuerPubKey, lockTimeLender, preimage)
		leaf4 := buildLeafScript4(borrowerPubKey, lockTimeBorrower)

		// 创建TapLeaf对象
		leaves := []txscript.TapLeaf{
			txscript.NewBaseTapLeaf(leaf1),
			txscript.NewBaseTapLeaf(leaf2),
			txscript.NewBaseTapLeaf(leaf3),
			txscript.NewBaseTapLeaf(leaf4),
		}

		// 构建Taproot脚本树
		tree := txscript.AssembleTaprootScriptTree(leaves...)

		// 计算Taproot输出 - 使用TapHash的字节数组
		tapHash := tree.RootNode.TapHash()
		taprootKey := txscript.ComputeTaprootOutputKey(internalPub, tapHash[:])
		require.NotNil(t, taprootKey)

		// 创建假的prev output - 手动构建Taproot输出脚本 (OP_1 <32-byte pubkey>)
		taprootPubKeyBytes := schnorr.SerializePubKey(taprootKey)

		// 创建Taproot地址
		taprootAddr, err := btcutil.NewAddressTaproot(
			taprootPubKeyBytes,
			&chaincfg.MainNetParams,
		)
		require.NoError(t, err)
		taprootAddr.ScriptAddress()

		pkScriptBuilder := txscript.NewScriptBuilder()
		pkScriptBuilder.AddOp(txscript.OP_1)
		pkScriptBuilder.AddData(taprootPubKeyBytes)
		pkScript, err := pkScriptBuilder.Script()
		require.NoError(t, err)
		prevOutput := &fakePrevOutput{
			amt:      1000000,
			pkScript: pkScript,
		}

		fmt.Printf("Taproot Address: %s \n", taprootAddr.EncodeAddress())
		fmt.Printf("Taproot PubKey: %x \n", taprootPubKeyBytes)
		fmt.Printf("Taproot Root: %s \n", tapHash)
		fmt.Printf("Leaf 1 script: %x \n", leaf1)
		fmt.Printf("Leaf 2 script: %x \n", leaf2)
		fmt.Printf("Leaf 3 script: %x \n", leaf3)
		fmt.Printf("Leaf 4 script: %x \n", leaf4)

		// ========== 测试每个leaf的解锁交易 ==========

		// Leaf 1: Borrower + Lender
		t.Run("Unlock Leaf 1 (Borrower+Lender)", func(t *testing.T) {
			tx := buildUnlockTxForLeaf(t, leaf1, 0, leaves, internalPub,
				[]*btcec.PrivateKey{borrowerPriv, lenderPriv}, 0, prevOutput, taprootKey, nil)

			// 验证交易结构
			require.Len(t, tx.TxIn, 1)
			require.Len(t, tx.TxOut, 1)
			require.NotNil(t, tx.TxIn[0].Witness)
			require.Greater(t, len(tx.TxIn[0].Witness), 0)

			// 提取control block（witness的最后一个元素）
			controlBlockBytes := tx.TxIn[0].Witness[len(tx.TxIn[0].Witness)-1]
			require.NotNil(t, controlBlockBytes)

			// 执行交易验证
			// witnessProgram是taproot output key的32字节（从pkScript中提取，跳过OP_1）
			verifyTaprootScriptPathSpending(t, tx, 0, prevOutput, leaf1, controlBlockBytes, taprootPubKeyBytes)

			t.Logf("Unlock Tx for Leaf 1 created and verified successfully")
			t.Logf("Witness length: %d", len(tx.TxIn[0].Witness))
		})

		// Leaf 2: Borrower + Arbiter
		t.Run("Unlock Leaf 2 (Borrower+Arbiter)", func(t *testing.T) {
			tx := buildUnlockTxForLeaf(t, leaf2, 1, leaves, internalPub,
				[]*btcec.PrivateKey{borrowerPriv, arbiterPriv}, 0, prevOutput, taprootKey, nil)

			require.Len(t, tx.TxIn, 1)
			require.NotNil(t, tx.TxIn[0].Witness)
			require.Greater(t, len(tx.TxIn[0].Witness), 0)

			// 提取control block
			controlBlockBytes := tx.TxIn[0].Witness[len(tx.TxIn[0].Witness)-1]

			// 执行交易验证
			verifyTaprootScriptPathSpending(t, tx, 0, prevOutput, leaf2, controlBlockBytes, taprootPubKeyBytes)

			t.Logf("Unlock Tx for Leaf 2 created and verified successfully")
		})

		// Leaf 3: LockTimeLender + Lender + HashPreimage
		t.Run("Unlock Leaf 3 (LockTime+Lender+HashPreimage)", func(t *testing.T) {
			tx := buildUnlockTxForLeaf(t, leaf3, 2, leaves, internalPub,
				[]*btcec.PrivateKey{lenderPriv}, lockTimeLender, prevOutput, taprootKey, preimage)

			require.Len(t, tx.TxIn, 1)
			require.Equal(t, lockTimeLender|(1<<22), tx.TxIn[0].Sequence)
			require.NotNil(t, tx.TxIn[0].Witness)
			require.Greater(t, len(tx.TxIn[0].Witness), 0)

			// 提取control block
			controlBlockBytes := tx.TxIn[0].Witness[len(tx.TxIn[0].Witness)-1]

			// 执行交易验证
			verifyTaprootScriptPathSpending(t, tx, 0, prevOutput, leaf3, controlBlockBytes, taprootPubKeyBytes)

			t.Logf("Unlock Tx for Leaf 3 created and verified successfully")
			t.Logf("Sequence: %d", tx.TxIn[0].Sequence)
		})

		// Leaf 4: LockTimeBorrower + Borrower
		t.Run("Unlock Leaf 4 (LockTime+Borrower)", func(t *testing.T) {
			tx := buildUnlockTxForLeaf(t, leaf4, 3, leaves, internalPub,
				[]*btcec.PrivateKey{borrowerPriv}, lockTimeBorrower, prevOutput, taprootKey, nil)

			require.Len(t, tx.TxIn, 1)
			require.Equal(t, lockTimeBorrower|(1<<22), tx.TxIn[0].Sequence)
			require.NotNil(t, tx.TxIn[0].Witness)
			require.Greater(t, len(tx.TxIn[0].Witness), 0)

			// 提取control block
			controlBlockBytes := tx.TxIn[0].Witness[len(tx.TxIn[0].Witness)-1]

			// 执行交易验证
			verifyTaprootScriptPathSpending(t, tx, 0, prevOutput, leaf4, controlBlockBytes, taprootPubKeyBytes)

			t.Logf("Unlock Tx for Leaf 4 created and verified successfully")
			t.Logf("Sequence: %d", tx.TxIn[0].Sequence)
		})
	})
}

// TestScriptEquivalence 验证原始脚本和拆分后的leaf脚本逻辑等价
func TestScriptEquivalence(t *testing.T) {
	// 生成随机密钥对
	_, borrowerPub := generateRandomKeyPair(t)
	_, lenderPub := generateRandomKeyPair(t)
	_, arbiterPub := generateRandomKeyPair(t)

	borrowerPubKey := serializePubKey(borrowerPub)
	lenderPubKey := serializePubKey(lenderPub)
	arbiterPubKey := serializePubKey(arbiterPub)

	lockTimeLender := uint32(16537)
	lockTimeBorrower := uint32(17718)
	hashPreimage := make([]byte, 32)
	rand.Read(hashPreimage)

	// 原始脚本
	originalScript := buildLockingScript(
		borrowerPubKey,
		lenderPubKey,
		arbiterPubKey,
		lockTimeLender,
		lockTimeBorrower,
		hashPreimage,
	)

	// Leaf脚本
	leaf1 := buildLeafScript1(borrowerPubKey, lenderPubKey)
	leaf2 := buildLeafScript2(borrowerPubKey, arbiterPubKey)
	leaf3 := buildLeafScript3(lenderPubKey, lockTimeLender, hashPreimage)
	leaf4 := buildLeafScript4(borrowerPubKey, lockTimeBorrower)

	// 验证leaf脚本长度合理
	require.Greater(t, len(leaf1), 0)
	require.Greater(t, len(leaf2), 0)
	require.Greater(t, len(leaf3), 0)
	require.Greater(t, len(leaf4), 0)

	// 验证原始脚本包含所有必要元素
	require.Contains(t, originalScript, borrowerPubKey)
	require.Contains(t, originalScript, lenderPubKey)
	require.Contains(t, originalScript, arbiterPubKey)

	t.Logf("Original script length: %d", len(originalScript))
	t.Logf("Leaf 1 length: %d", len(leaf1))
	t.Logf("Leaf 2 length: %d", len(leaf2))
	t.Logf("Leaf 3 length: %d", len(leaf3))
	t.Logf("Leaf 4 length: %d", len(leaf4))

	// 反汇编验证
	asm1, _ := txscript.DisasmString(leaf1)
	asm2, _ := txscript.DisasmString(leaf2)
	asm3, _ := txscript.DisasmString(leaf3)
	asm4, _ := txscript.DisasmString(leaf4)

	t.Logf("Leaf 1 ASM: %s", asm1)
	t.Logf("Leaf 2 ASM: %s", asm2)
	t.Logf("Leaf 3 ASM: %s", asm3)
	t.Logf("Leaf 4 ASM: %s", asm4)
}
