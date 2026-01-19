# P2WSH 脚本地址生成器

这个Go程序用于构建P2WSH（Pay to Witness Script Hash）脚本地址，实现了一个复杂的借贷场景锁定脚本。

## 功能

- 构建复杂的多条件锁定脚本
- 生成P2WSH地址（主网和测试网）
- 打印脚本的多种格式（十六进制、ASM格式、操作码解析）
- 显示脚本哈希（SHA256）

## 脚本结构

脚本实现了以下逻辑：

1. **路径1**: Borrower + Lender 双重签名
2. **路径2**: Borrower + Arbiter 双重签名  
3. **路径3**: 时间锁（Lender） + Lender签名 + HashPreimage验证
4. **路径4**: 时间锁（Borrower） + Borrower签名

## 安装依赖

```bash
go mod tidy
```

或者手动安装：

```bash
go get github.com/btcsuite/btcd@latest
go get github.com/btcsuite/btcutil@latest
```

## 运行

```bash
go run main.go
```

## 配置

在 `main.go` 中修改以下参数：

- `borrowerPubKeyHex`: 借款人公钥（33字节压缩公钥，十六进制）
- `lenderPubKeyHex`: 贷款人公钥（33字节压缩公钥，十六进制）
- `arbiterPubKeyHex`: 仲裁者公钥（33字节压缩公钥，十六进制）
- `lockTimeLender`: 贷款人时间锁（相对时间，以512秒为单位）
- `lockTimeBorrower`: 借款人时间锁（相对时间，以512秒为单位）
- `hashPreimageHex`: HashPreimage的哈希值（32字节，十六进制）

## 输出

程序会输出：
1. 锁定脚本的十六进制表示
2. 锁定脚本的ASM格式（可读的操作码）
3. 锁定脚本的详细操作码解析
4. 脚本哈希（SHA256）
5. P2WSH地址（主网和测试网）

