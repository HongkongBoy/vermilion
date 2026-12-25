package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wpsec/ARTEX-local/db"
	"github.com/wpsec/ARTEX-local/internal/testpg"
)

const testDatabaseTimeout = 15 * time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(requestedPackages []string) error {
	baseDSN := os.Getenv("ARTEX_PG_DSN")
	if _, err := testpg.Parse(baseDSN); err != nil {
		return err
	}
	baseIntegrationDSN := os.Getenv("ARTEX_TEST_PG_DSN")
	if _, err := testpg.Parse(baseIntegrationDSN); err != nil {
		return fmt.Errorf("ARTEX_TEST_PG_DSN: %w", err)
	}

	list := exec.Command("go", "list", "./...")
	packagesOutput, err := list.Output()
	if err != nil {
		return fmt.Errorf("列出 Go 测试包失败: %w", err)
	}
	packages := strings.Fields(string(packagesOutput))
	if len(packages) == 0 {
		return errors.New("没有找到 Go 测试包")
	}
	packages, err = selectTestPackages(packages, requestedPackages)
	if err != nil {
		return err
	}

	var runID [6]byte
	if _, err := rand.Read(runID[:]); err != nil {
		return fmt.Errorf("生成测试数据库标识失败: %w", err)
	}
	for index, packagePath := range packages {
		databaseID := fmt.Sprintf("%d_%s_%d", os.Getpid(), hex.EncodeToString(runID[:]), index)
		databaseName := "artex_test_" + databaseID
		integrationDatabaseName := "artex_test_integration_" + databaseID
		packageDSN, err := withDatabaseName(baseDSN, databaseName)
		if err != nil {
			return err
		}
		integrationDSN, err := withDatabaseName(baseIntegrationDSN, integrationDatabaseName)
		if err != nil {
			return err
		}
		if err := runPackage(packagePath, databaseName, packageDSN, integrationDatabaseName, integrationDSN); err != nil {
			return err
		}
	}
	return nil
}

func selectTestPackages(packages, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return packages, nil
	}
	available := make(map[string]struct{}, len(packages))
	for _, packagePath := range packages {
		available[packagePath] = struct{}{}
	}
	wanted := make(map[string]struct{}, len(requested))
	for _, packagePath := range requested {
		if _, ok := available[packagePath]; !ok {
			return nil, fmt.Errorf("Go 包不存在于当前模块: %s", packagePath)
		}
		wanted[packagePath] = struct{}{}
	}
	selected := make([]string, 0, len(wanted))
	for _, packagePath := range packages {
		if _, ok := wanted[packagePath]; ok {
			selected = append(selected, packagePath)
			delete(wanted, packagePath)
		}
	}
	return selected, nil
}

func runPackage(packagePath, databaseName, packageDSN, integrationDatabaseName, integrationDSN string) (resultErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), testDatabaseTimeout)
	defer cancel()

	appDatabaseCreated := false
	integrationDatabaseCreated := false
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), testDatabaseTimeout)
		defer cleanupCancel()
		if integrationDatabaseCreated {
			if err := dropTestDatabase(cleanupCtx, integrationDSN, integrationDatabaseName); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("清理 %s 的集成测试库失败: %w", packagePath, err))
			}
		}
		if appDatabaseCreated {
			if err := dropTestDatabase(cleanupCtx, packageDSN, databaseName); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("清理 %s 的测试库失败: %w", packagePath, err))
			}
		}
	}()

	if err := createTestDatabase(ctx, packageDSN, databaseName); err != nil {
		return fmt.Errorf("为 %s 创建独立测试库失败: %w", packagePath, err)
	}
	appDatabaseCreated = true
	if err := createTestDatabase(ctx, integrationDSN, integrationDatabaseName); err != nil {
		return fmt.Errorf("为 %s 创建集成测试库失败: %w", packagePath, err)
	}
	integrationDatabaseCreated = true

	pg, err := db.Open(packageDSN)
	if err != nil {
		return fmt.Errorf("初始化 %s 的测试库失败: %w", packagePath, err)
	}
	if err := pg.Close(); err != nil {
		return fmt.Errorf("关闭 %s 的测试库连接失败: %w", packagePath, err)
	}

	command := exec.Command("go", "test", "-p", "1", packagePath)
	command.Env = withDatabaseEnvironment(os.Environ(), packageDSN, integrationDSN)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("Go 测试包 %s 失败: %w", packagePath, err)
	}
	return nil
}

func createTestDatabase(ctx context.Context, testDSN, databaseName string) (resultErr error) {
	identifier, err := testDatabaseIdentifier(databaseName)
	if err != nil {
		return err
	}
	adminDSN, err := maintenanceDSN(testDSN)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("连接本机 PostgreSQL 失败: %w", err)
	}
	created := false
	defer func() {
		if err := conn.Close(context.Background()); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("关闭 PostgreSQL 管理连接失败: %w", err))
			if created {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), testDatabaseTimeout)
				defer cancel()
				if cleanupErr := dropTestDatabase(cleanupCtx, testDSN, databaseName); cleanupErr != nil {
					resultErr = errors.Join(resultErr, fmt.Errorf("创建失败后清理临时数据库失败: %w", cleanupErr))
				}
			}
		}
	}()

	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname=$1)`, databaseName).Scan(&exists); err != nil {
		return fmt.Errorf("检查临时数据库名称失败: %w", err)
	}
	if exists {
		return fmt.Errorf("临时数据库 %s 已存在，拒绝复用", databaseName)
	}
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+identifier.Sanitize()); err != nil {
		return fmt.Errorf("创建临时数据库失败: %w", err)
	}
	created = true
	return nil
}

func dropTestDatabase(ctx context.Context, testDSN, databaseName string) (resultErr error) {
	identifier, err := testDatabaseIdentifier(databaseName)
	if err != nil {
		return err
	}
	adminDSN, err := maintenanceDSN(testDSN)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return fmt.Errorf("连接本机 PostgreSQL 清理临时库失败: %w", err)
	}
	defer func() {
		if err := conn.Close(context.Background()); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("关闭 PostgreSQL 清理连接失败: %w", err))
		}
	}()
	if _, err := conn.Exec(ctx, "DROP DATABASE "+identifier.Sanitize()); err != nil {
		return fmt.Errorf("删除临时数据库 %s 失败: %w", databaseName, err)
	}
	return nil
}

func testDatabaseIdentifier(databaseName string) (pgx.Identifier, error) {
	if !strings.HasPrefix(databaseName, "artex_test_") || len(databaseName) > 63 {
		return nil, errors.New("拒绝使用非临时测试数据库名称")
	}
	for _, char := range databaseName {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return nil, errors.New("临时测试数据库名称包含无效字符")
		}
	}
	return pgx.Identifier{databaseName}, nil
}

func maintenanceDSN(testDSN string) (string, error) {
	u, err := testpg.Parse(testDSN)
	if err != nil {
		return "", err
	}
	u.Path = "/postgres"
	u.RawPath = ""
	return u.String(), nil
}

func withDatabaseName(dsn, databaseName string) (string, error) {
	u, err := testpg.Parse(dsn)
	if err != nil {
		return "", err
	}
	u.Path = "/" + databaseName
	u.RawPath = ""
	return u.String(), nil
}

func withDatabaseEnvironment(environment []string, dsn, integrationDSN string) []string {
	filtered := make([]string, 0, len(environment)+2)
	for _, entry := range environment {
		if strings.HasPrefix(entry, "ARTEX_PG_DSN=") || strings.HasPrefix(entry, "ARTEX_TEST_PG_DSN=") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered, "ARTEX_PG_DSN="+dsn, "ARTEX_TEST_PG_DSN="+integrationDSN)
}
