package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"opsview/internal/executor"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

var projectMigration func(context.Context, string, string, bool) error

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate-project" {
		if len(os.Args) != 5 || projectMigration == nil || (os.Args[4] != "preview" && os.Args[4] != "apply") {
			log.Fatal("usage: executor migrate-project CODE NGINX_ID preview|apply")
		}
		if err := projectMigration(context.Background(), os.Args[2], os.Args[3], os.Args[4] == "apply"); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "saas-handoff-public-key" {
		flags := flag.NewFlagSet("saas-handoff-public-key", flag.ExitOnError)
		root := flags.String("root", "/var/lib/opsview/managed", "节点受管数据目录")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 {
			log.Fatal("不接受额外参数")
		}
		key, err := (&executor.Engine{Root: *root}).SaaSHandoffPublicKey()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(key)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "saas-message-relay" {
		flags := flag.NewFlagSet("saas-message-relay", flag.ExitOnError)
		root := flags.String("root", "/var/lib/opsview/managed", "节点受管数据目录")
		resource := flags.String("resource", "", "本站 OpsView 资源编号")
		action := flags.String("action", "", "enable 或 disable")
		_ = flags.Parse(os.Args[2:])
		if flags.NArg() != 0 || (*action != "enable" && *action != "disable") {
			log.Fatal("必须指定本站资源编号和 enable 或 disable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := (&executor.Engine{Root: *root}).SetSaaSMessageRelay(ctx, *resource, *action == "enable"); err != nil {
			log.Fatal(err)
		}
		return
	}
	root := flag.String("root", "/var/lib/opsview/managed", "受管理业务数据目录")
	socket := flag.String("socket", "/run/opsview/executor.sock", "Unix Socket 路径")
	trust := flag.String("trust-dir", "/etc/opsview/trust.d", "受信任公钥目录")
	group := flag.String("group", "opsview", "允许连接的系统组")
	flag.Parse()
	g, err := user.LookupGroup(*group)
	if err != nil {
		log.Fatal(err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	engine := &executor.Engine{Root: *root, TrustDir: *trust, SocketGID: gid}
	log.Printf("OpsView executor listening on %s", *socket)
	if err = engine.Serve(ctx, *socket); err != nil {
		log.Fatal(err)
	}
}
