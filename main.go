package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"syscall"
	"unsafe"
)

const configFile = ".env_config.json"

type Config struct {
	PasswordHash string                    `json:"password_hash"`
	Salt         string                    `json:"salt"`
	Environments map[string]map[string]string `json:"environments"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]
	switch command {
	case "init":
		handleInit()
	case "set":
		handleSet()
	case "get":
		handleGet()
	case "list":
		handleList()
	case "export":
		handleExport()
	default:
		fmt.Printf("未知命令: %s\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("使用方法:")
	fmt.Println("  go run main.go init                     初始化，设置主密码（交互式输入）")
	fmt.Println("  go run main.go set <key> <value> --env <env>       设置配置项")
	fmt.Println("  go run main.go get <key> --env <env>               获取配置项")
	fmt.Println("  go run main.go list --env <env>                    列出某环境所有key")
	fmt.Println("  go run main.go export --env <env>                  导出为.env格式")
}

func handleInit() {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	fs.Parse(os.Args[2:])

	if _, err := os.Stat(configFile); err == nil {
		fmt.Println("错误: 配置已存在，如需重新初始化请先删除 " + configFile)
		os.Exit(1)
	}

	password, err := readPassword("请设置主密码: ")
	if err != nil {
		fmt.Printf("错误: 读取密码失败 - %v\n", err)
		os.Exit(1)
	}
	if password == "" {
		fmt.Println("错误: 密码不能为空")
		os.Exit(1)
	}

	password2, err := readPassword("\n请再次输入主密码: ")
	if err != nil {
		fmt.Printf("错误: 读取密码失败 - %v\n", err)
		os.Exit(1)
	}

	if password != password2 {
		fmt.Println("\n错误: 两次输入的密码不一致")
		os.Exit(1)
	}

	salt := generateSalt()
	hash := hashPassword(password, salt)

	config := &Config{
		PasswordHash: hash,
		Salt:         salt,
		Environments: make(map[string]map[string]string),
	}

	if err := saveConfig(config); err != nil {
		fmt.Printf("\n错误: 保存配置失败 - %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n初始化成功！主密码已设置。")
}

func handleSet() {
	fs := flag.NewFlagSet("set", flag.ExitOnError)
	env := fs.String("env", "", "环境名称")
	fs.Parse(os.Args[2:])

	args := fs.Args()
	if len(args) < 2 {
		fmt.Println("错误: 请提供 key 和 value")
		fmt.Println("用法: go run main.go set <key> <value> --env <env>")
		os.Exit(1)
	}

	key := args[0]
	value := args[1]

	if *env == "" {
		fmt.Println("错误: --env 参数不能为空")
		os.Exit(1)
	}

	config, err := loadConfig()
	if err != nil {
		fmt.Printf("错误: 加载配置失败 - %v\n", err)
		os.Exit(1)
	}

	password, err := readPassword("请输入主密码: ")
	if err != nil {
		fmt.Printf("错误: 读取密码失败 - %v\n", err)
		os.Exit(1)
	}

	if !verifyPassword(config, password) {
		fmt.Println("错误: 密码错误")
		os.Exit(1)
	}

	encryptionKey := deriveKey(password, config.Salt)

	if config.Environments[*env] == nil {
		config.Environments[*env] = make(map[string]string)
	}

	encryptedValue, err := encrypt(encryptionKey, value)
	if err != nil {
		fmt.Printf("错误: 加密失败 - %v\n", err)
		os.Exit(1)
	}

	config.Environments[*env][key] = encryptedValue

	if err := saveConfig(config); err != nil {
		fmt.Printf("错误: 保存配置失败 - %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("已设置 %s.%s\n", *env, key)
}

func handleGet() {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	env := fs.String("env", "", "环境名称")
	fs.Parse(os.Args[2:])

	args := fs.Args()
	if len(args) < 1 {
		fmt.Println("错误: 请提供 key")
		fmt.Println("用法: go run main.go get <key> --env <env>")
		os.Exit(1)
	}

	key := args[0]

	if *env == "" {
		fmt.Println("错误: --env 参数不能为空")
		os.Exit(1)
	}

	config, err := loadConfig()
	if err != nil {
		fmt.Printf("错误: 加载配置失败 - %v\n", err)
		os.Exit(1)
	}

	password, err := readPassword("请输入主密码: ")
	if err != nil {
		fmt.Printf("错误: 读取密码失败 - %v\n", err)
		os.Exit(1)
	}

	if !verifyPassword(config, password) {
		fmt.Println("错误: 密码错误")
		os.Exit(1)
	}

	envConfig, ok := config.Environments[*env]
	if !ok {
		fmt.Printf("错误: 环境 '%s' 不存在\n", *env)
		os.Exit(1)
	}

	encryptedValue, ok := envConfig[key]
	if !ok {
		fmt.Printf("错误: 配置项 '%s' 在环境 '%s' 中不存在\n", key, *env)
		os.Exit(1)
	}

	encryptionKey := deriveKey(password, config.Salt)
	value, err := decrypt(encryptionKey, encryptedValue)
	if err != nil {
		fmt.Printf("错误: 解密失败 - %v\n", err)
		os.Exit(1)
	}

	fmt.Println(value)
}

func handleList() {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	env := fs.String("env", "", "环境名称")
	fs.Parse(os.Args[2:])

	if *env == "" {
		fmt.Println("错误: --env 参数不能为空")
		os.Exit(1)
	}

	config, err := loadConfig()
	if err != nil {
		fmt.Printf("错误: 加载配置失败 - %v\n", err)
		os.Exit(1)
	}

	envConfig, ok := config.Environments[*env]
	if !ok {
		fmt.Printf("错误: 环境 '%s' 不存在\n", *env)
		os.Exit(1)
	}

	keys := make([]string, 0, len(envConfig))
	for key := range envConfig {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	fmt.Printf("环境 '%s' 的配置项:\n", *env)
	for _, key := range keys {
		fmt.Printf("  %s\n", key)
	}
}

func handleExport() {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	env := fs.String("env", "", "环境名称")
	fs.Parse(os.Args[2:])

	if *env == "" {
		fmt.Println("错误: --env 参数不能为空")
		os.Exit(1)
	}

	config, err := loadConfig()
	if err != nil {
		fmt.Printf("错误: 加载配置失败 - %v\n", err)
		os.Exit(1)
	}

	password, err := readPassword("请输入主密码: ")
	if err != nil {
		fmt.Printf("\n错误: 读取密码失败 - %v\n", err)
		os.Exit(1)
	}

	if !verifyPassword(config, password) {
		fmt.Println("\n错误: 密码错误")
		os.Exit(1)
	}

	envConfig, ok := config.Environments[*env]
	if !ok {
		fmt.Printf("\n错误: 环境 '%s' 不存在\n", *env)
		os.Exit(1)
	}

	encryptionKey := deriveKey(password, config.Salt)

	keys := make([]string, 0, len(envConfig))
	for key := range envConfig {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		encryptedValue := envConfig[key]
		value, err := decrypt(encryptionKey, encryptedValue)
		if err != nil {
			fmt.Printf("错误: 解密 '%s' 失败 - %v\n", key, err)
			os.Exit(1)
		}
		fmt.Printf("%s=%s\n", key, value)
	}
}

func generateSalt() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashPassword(password, salt string) string {
	h := sha256.New()
	h.Write([]byte(salt + password))
	return hex.EncodeToString(h.Sum(nil))
}

func verifyPassword(config *Config, password string) bool {
	return hashPassword(password, config.Salt) == config.PasswordHash
}

func deriveKey(password, salt string) []byte {
	h := sha256.New()
	h.Write([]byte(salt + password))
	return h.Sum(nil)
}

func encrypt(key, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decrypt(key, ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("密文太短")
	}

	nonce, ciphertextBytes := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func loadConfig() (*Config, error) {
	data, err := os.ReadFile(configFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("配置文件不存在，请先运行 init 命令")
		}
		return nil, err
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, err
	}

	return &config, nil
}

func saveConfig(config *Config) error {
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(configFile, data, 0600)
}

func readPassword(prompt string) (string, error) {
	fmt.Print(prompt)

	fd := int(os.Stdin.Fd())

	var oldState syscall.Termios
	if _, _, err := syscall.Syscall6(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&oldState)), 0, 0, 0); err != 0 {
		return "", err
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, err := syscall.Syscall6(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&newState)), 0, 0, 0); err != 0 {
		return "", err
	}

	defer func() {
		syscall.Syscall6(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&oldState)), 0, 0, 0)
	}()

	var buf [128]byte
	n, err := syscall.Read(fd, buf[:])
	if err != nil {
		return "", err
	}

	password := string(buf[:n])
	password = password[:len(password)-1]

	return password, nil
}
