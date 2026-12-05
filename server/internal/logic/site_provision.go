package logic

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"opsview/internal/dao"
	"opsview/internal/model"
	"opsview/internal/saasintegration"
)

func (a *App) provisionSite(ctx context.Context, op model.Operation, log func(string)) (model.Config, error) {
	return a.provisionSiteWithGuard(ctx, op, log, nil)
}

func (a *App) provisionSiteWithGuard(ctx context.Context, op model.Operation, log func(string), guard func() bool) (model.Config, error) {
	preparation := op.Params.String("saasDomainPrepareTask")
	site, err := a.Store.Resource(op.Resource.ID)
	if err != nil {
		return nil, err
	}
	if guard != nil && (site.Revision != op.Resource.Revision || !guard()) {
		return nil, errors.New("机器身份或资源版本已变更，需核对原任务")
	}
	checkPreparation := func() error {
		if preparation == "" {
			return nil
		}
		in, group := dao.SaaSDomainAdmissionFor(op)
		deadline, valid := saasintegration.DomainHandoffDeadline(in.SiteExpiresAt)
		if !group || !valid || !deadline.After(time.Now()) || in.SiteExpiresAt != site.Config.String("expiresAt") {
			return errors.New("域名组备站期限已到期或发生变化")
		}
		_, err := a.Store.ValidateSaaSPrepare(ctx, model.Task{ID: preparation}, op, SaaSAuthorityTaken)
		return err
	}
	if id := site.Config.String("databaseId"); id != "" {
		db, er := a.Store.Resource(id)
		if er != nil {
			return nil, er
		}
		if db.Status != "ready" {
			log("1/2 创建或核对关联数据库（凭据不写入日志）")
			params := model.Config{"resume": true}
			if guard != nil {
				params["saasDedicatedSite"] = op.Params.String("saasSite")
				if request := site.Config.String("saasMySQLTargetRequest"); request != "" {
					params["saasMySQLTargetRequest"] = request
				}
				if site.Config.Bool("saasMySQLMessages") {
					params["saasMessageStore"] = true
				}
			}
			if guard != nil && !guard() {
				return nil, errors.New("建库前授权已变更")
			}
			if preparation != "" {
				if err := checkPreparation(); err != nil {
					return nil, err
				}
				if er := a.Store.StartSaaSDomainPreparationEffect(ctx, preparation, dao.DomainPrepareDatabaseStarted); er != nil {
					return nil, er
				}
				if !guard() {
					return nil, errors.New("建库前授权已变更")
				}
				params["resume"] = false
			}
			data, er := a.Executor.Execute(ctx, model.Operation{Name: "database.create", Resource: db, Params: params}, func(string) {})
			if er != nil {
				return nil, fmt.Errorf("数据库步骤失败，资源保留供重试：%w", er)
			}
			for k, v := range data {
				db.Config[k] = v
			}
			db.Status = "ready"
			if preparation != "" {
				if !guard() {
					return nil, errors.New("建库回执待核对")
				}
				er = a.Store.CompleteSaaSHandoffPreparationDatabase(preparation, db)
			} else {
				er = a.Store.Update(&db)
			}
			if er != nil {
				return nil, er
			}
		} else {
			log("1/2 复用已成功创建的关联数据库")
		}
	}
	log("2/2 部署站点并验证访问")
	name := "site.apply"
	if guard != nil {
		if !guard() {
			return nil, errors.New("机器身份已被撤销，需核对原任务")
		}
		params := saasPrepareExecutorParameters(op)
		if preparation != "" {
			if err := checkPreparation(); err != nil {
				return nil, err
			}
			if err := a.Store.StartSaaSDomainPreparationEffect(ctx, preparation, dao.DomainPrepareSiteStarted); err != nil {
				return nil, err
			}
			if !guard() {
				return nil, errors.New("写入入口前授权已变更")
			}
		}
		return a.Executor.Execute(ctx, model.Operation{Name: "site.saas-prepare", Resource: site, Params: params}, log)
	}
	if op.Params.String("certificate") != "" || op.Params.String("privateKey") != "" {
		name = "site.certificate"
	}
	return a.Executor.Execute(ctx, model.Operation{Name: name, Resource: site, Params: op.Params}, log)
}

func saasPrepareExecutorParameters(op model.Operation) model.Config {
	params := model.Config{"proof": op.Params.String("saasProof"), "preparedIPv6": op.Params.Bool("saasPreparedIPv6"),
		"saasSite": op.Params.String("saasSite"), "saasNode": op.Params.String("saasNode"),
		"saasPrincipal": op.Params.String("saasPrincipal"), "saasRequest": op.Params.String("saasRequest")}
	if admission, group := dao.SaaSDomainAdmissionFor(op); group {
		params["saasDomainGroup"] = strings.Join(admission.Domains.Names(), " ")
		key := saasintegration.ActivationKey{Node: params.String("saasNode"), Principal: params.String("saasPrincipal"), Site: params.String("saasSite"), Request: params.String("saasRequest")}
		params["saasAdmissionSHA"], _ = admission.Digest(key)
		params["saasSiteExpiresAt"] = admission.SiteExpiresAt
	}
	return params
}
