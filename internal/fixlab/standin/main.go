//go:build fixlab

// Command standin answers for cloud providers on a machine of the fix lab. The names of their interfaces lead to it
// there. It does what their references say of the requests that the fixes make, and no more. AWS is played by moto,
// which it passes requests on to.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type object = map[string]any

var (
	mux = http.NewServeMux()
	mu  sync.Mutex
	ids = 1000 // of what is made
)

// handle answers a request with the result of f as JSON.
func handle(pattern string, f func(r *http.Request, body object) (status int, answer any)) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body object
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 && json.Unmarshal(raw, &body) != nil {
			body = object{}
			if form, err := url.ParseQuery(string(raw)); err == nil {
				for k := range form {
					body[k] = form.Get(k)
				}
			}
		}
		status, answer := f(r, body)
		log.Printf("%s %s%s %s -> %d", r.Method, r.Host, r.URL.RequestURI(), raw, status)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if answer != nil {
			_ = json.NewEncoder(w).Encode(answer)
		}
	})
}

// show answers with the same thing until something changes it.
func show(pattern string, answer func() any) {
	handle(pattern, func(*http.Request, object) (int, any) { return http.StatusOK, answer() })
}

func find(list []object, key, value string) object {
	i := slices.IndexFunc(list, func(o object) bool { return fmt.Sprint(o[key]) == value })
	if i < 0 {
		return nil
	}
	return list[i]
}

func newID() int { ids++; return ids }

// parse reads the state that a provider starts with.
func parse(raw string) []object {
	var out []object
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		panic(err)
	}
	return out
}

func objects(v any) []object {
	list, _ := v.([]any)
	out := make([]object, len(list))
	for i := range list {
		out[i], _ = list[i].(object)
	}
	return out
}

/* ---------- docs.hetzner.cloud ---------- */

func hetzner() {
	const api = "api.hetzner.cloud/v1"
	firewalls := parse(`[
		{"id": 37, "name": "login", "labels": {}, "created": "2026-01-30T23:50:00Z", "applied_to": [{"type": "server", "server": {"id": 42}}], "rules": [
			{"direction": "in", "protocol": "tcp", "port": "22", "source_ips": ["0.0.0.0/0", "::/0"], "destination_ips": [], "description": null}]},
		{"id": 38, "name": "web", "labels": {}, "created": "2026-01-30T23:50:00Z", "applied_to": [{"type": "server", "server": {"id": 42}}], "rules": [
			{"direction": "in", "protocol": "tcp", "port": "3306", "source_ips": ["0.0.0.0/0", "::/0"], "destination_ips": [], "description": "shop database"},
			{"direction": "in", "protocol": "tcp", "port": "6379", "source_ips": ["0.0.0.0/0", "198.51.100.7/32"], "destination_ips": [], "description": null}]}]`)
	page := object{"pagination": object{"page": 1, "per_page": 25, "previous_page": nil, "next_page": nil, "last_page": 1, "total_entries": 1}}
	missing := object{"error": object{"code": "not_found", "message": "firewall not found"}}
	handle("GET "+api+"/firewalls", func(r *http.Request, _ object) (int, any) {
		list := firewalls
		if name := r.URL.Query().Get("name"); name != "" {
			list = []object{}
			if fw := find(firewalls, "name", name); fw != nil {
				list = append(list, fw)
			}
		}
		return http.StatusOK, object{"firewalls": list, "meta": page}
	})
	handle("GET "+api+"/firewalls/{id}", func(r *http.Request, _ object) (int, any) {
		if fw := find(firewalls, "id", r.PathValue("id")); fw != nil {
			return http.StatusOK, object{"firewall": fw}
		}
		return http.StatusNotFound, missing
	})
	handle("POST "+api+"/firewalls/{id}/actions/set_rules", func(r *http.Request, body object) (int, any) {
		fw := find(firewalls, "id", r.PathValue("id"))
		if fw == nil {
			return http.StatusNotFound, missing
		}
		rules := objects(body["rules"])
		for i, rule := range rules {
			if rule["direction"] == "in" && len(rule["source_ips"].([]any)) == 0 {
				return http.StatusUnprocessableEntity, object{"error": object{"code": "invalid_input", "message": "source_ips is missing"}}
			}
			rules[i] = object{"destination_ips": []any{}, "description": nil} // Hetzner names what a rule leaves out
			maps.Copy(rules[i], rule)
		}
		fw["rules"] = rules
		now := time.Now().UTC().Format(time.RFC3339)
		return http.StatusCreated, object{"actions": []object{{"id": newID(), "command": "set_firewall_rules", "status": "success", "progress": 100,
			"started": now, "finished": now, "resources": []object{{"id": 38, "type": "firewall"}}, "error": nil}}}
	})
	show("GET "+api+"/actions", func() any { return object{"actions": []object{}, "meta": page} })
	show("GET "+api+"/servers", func() any {
		return object{"servers": parse(`[{"id": 42, "name": "web", "public_net": {"ipv4": {"ip": "203.0.113.9"}, "ipv6": {"ip": "2001:db8:9::/64"}}}]`), "meta": page}
	})
}

/* ---------- docs.digitalocean.com/reference/api ---------- */

func digitalOcean() {
	const api = "api.digitalocean.com/v2"
	firewalls := parse(`[{"id": "bb4b2611-3d72-467b-8602-280330ecd65c", "name": "web", "status": "succeeded", "created_at": "2026-05-23T21:24:00Z", "pending_changes": [], "droplet_ids": [8043964], "tags": [],
		"inbound_rules": [
			{"protocol": "tcp", "ports": "443", "sources": {"addresses": ["0.0.0.0/0", "::/0"]}},
			{"protocol": "tcp", "ports": "5432", "sources": {"addresses": ["0.0.0.0/0", "::/0"], "tags": ["app"]}}],
		"outbound_rules": [{"protocol": "tcp", "ports": "all", "destinations": {"addresses": ["0.0.0.0/0", "::/0"]}}]}]`)
	links := object{"links": object{}, "meta": object{"total": 1}}
	with := func(key string, v any) object {
		return object{key: v, "links": links["links"], "meta": links["meta"]}
	}
	show("GET "+api+"/firewalls", func() any { return with("firewalls", firewalls) })
	show("GET "+api+"/droplets", func() any {
		return with("droplets", parse(`[{"id": 8043964, "name": "web", "tags": [], "region": {"slug": "nyc3"}, "networks": {"v4": [{"ip_address": "203.0.113.10", "type": "public"}], "v6": []}}]`))
	})
	show("GET "+api+"/reserved_ips", func() any { return with("reserved_ips", []object{}) })
	for _, method := range []string{"POST", "DELETE"} {
		handle(method+" "+api+"/firewalls/{id}/rules", func(r *http.Request, body object) (int, any) {
			fw := find(firewalls, "id", r.PathValue("id"))
			if fw == nil {
				return http.StatusNotFound, object{"id": "not_found", "message": "firewall not found"}
			}
			rules := objects(fw["inbound_rules"])
			for _, rule := range objects(body["inbound_rules"]) {
				i := slices.IndexFunc(rules, func(o object) bool { return reflect.DeepEqual(plain(o), plain(rule)) })
				switch {
				case r.Method == "POST":
					rules = append(rules, rule)
				case i < 0:
					return http.StatusUnprocessableEntity, object{"id": "unprocessable_entity", "message": "the rule does not exist"}
				default:
					rules = slices.Delete(rules, i, i+1)
				}
			}
			list := make([]any, len(rules))
			for i := range rules {
				list[i] = rules[i]
			}
			fw["inbound_rules"] = list
			return http.StatusNoContent, nil
		})
	}
}

// plain drops what is empty, which is the same as missing.
func plain(o object) object {
	out := object{}
	for k, v := range o {
		if m, ok := v.(object); ok {
			v = plain(m)
		}
		if l, ok := v.([]any); ok && len(l) == 0 || v == nil || v == "" {
			continue
		}
		out[k] = v
	}
	return out
}

/* ---------- www.vultr.com/api ---------- */

func vultr() {
	const api, group = "api.vultr.com/v2", "cb676a46-66fd-4dfb-b839-443f2e6c0b60"
	rules := parse(`[
		{"id": 1, "ip_type": "v4", "type": "v4", "action": "accept", "protocol": "tcp", "port": "443", "subnet": "0.0.0.0", "subnet_size": 0, "source": "", "notes": ""},
		{"id": 2, "ip_type": "v4", "type": "v4", "action": "accept", "protocol": "tcp", "port": "27017", "subnet": "0.0.0.0", "subnet_size": 0, "source": "", "notes": "shop database"},
		{"id": 3, "ip_type": "v6", "type": "v6", "action": "accept", "protocol": "tcp", "port": "27017", "subnet": "::", "subnet_size": 0, "source": "", "notes": ""}]`)
	meta := object{"total": 3, "links": object{"next": "", "prev": ""}}
	show("GET "+api+"/firewalls", func() any {
		return object{"firewall_groups": []object{{"id": group, "description": "web", "instance_count": 1, "rule_count": len(rules), "max_rule_count": 50}}, "meta": meta}
	})
	show("GET "+api+"/firewalls/"+group+"/rules", func() any { return object{"firewall_rules": rules, "meta": meta} })
	handle("DELETE "+api+"/firewalls/"+group+"/rules/{rule}", func(r *http.Request, _ object) (int, any) {
		i := slices.IndexFunc(rules, func(o object) bool { return fmt.Sprint(o["id"]) == r.PathValue("rule") })
		if i < 0 {
			return http.StatusNotFound, object{"error": "Invalid rule.", "status": 404}
		}
		rules = slices.Delete(rules, i, i+1)
		return http.StatusNoContent, nil
	})
	handle("POST "+api+"/firewalls/"+group+"/rules", func(_ *http.Request, body object) (int, any) {
		for _, name := range []string{"ip_type", "protocol", "subnet", "subnet_size"} {
			if _, ok := body[name]; !ok {
				return http.StatusBadRequest, object{"error": name + " is missing", "status": 400}
			}
		}
		rule := object{"id": newID(), "type": body["ip_type"], "action": "accept", "source": "", "notes": ""}
		for k, v := range body {
			rule[k] = v
		}
		rules = append(rules, rule)
		return http.StatusCreated, object{"firewall_rule": rule}
	})
	show("GET "+api+"/instances", func() any {
		return object{"instances": []object{{"id": "4f0f12e5-1f84-404f-aa84-85f431ea5ec2", "label": "web", "main_ip": "203.0.113.11", "v6_main_ip": "", "region": "fra", "firewall_group_id": group}}, "meta": meta}
	})
}

/* ---------- cloud.google.com/compute/docs/reference and /iam/docs/reference ---------- */

func google() {
	const compute, iam = "compute.googleapis.com/compute/v1/projects/shop", "iam.googleapis.com/v1/projects/shop"
	self := "https://www.googleapis.com/compute/v1/projects/shop/global/"
	firewalls := parse(`[
		{"kind": "compute#firewall", "id": "101", "name": "allow-database", "network": "` + self + `networks/default", "direction": "INGRESS", "priority": 1000, "disabled": false, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["5432"]}]},
		{"kind": "compute#firewall", "id": "102", "name": "allow-web", "network": "` + self + `networks/default", "direction": "INGRESS", "priority": 1000, "disabled": false, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443", "9200"]}]}]`)
	for _, fw := range firewalls {
		fw["selfLink"] = self + "firewalls/" + fw["name"].(string)
	}
	missing := object{"error": object{"code": 404, "message": "The resource was not found", "status": "NOT_FOUND"}}
	operation := func(name string) object {
		return object{"kind": "compute#operation", "id": name, "name": "operation-" + name, "status": "DONE", "progress": 100, "operationType": "patch",
			"selfLink": self + "operations/operation-" + name, "targetLink": self + "firewalls/allow-database"}
	}
	show("GET "+compute+"/global/firewalls", func() any {
		return object{"kind": "compute#firewallList", "id": "projects/shop/global/firewalls", "items": firewalls}
	})
	handle("GET "+compute+"/global/firewalls/{name}", func(r *http.Request, _ object) (int, any) {
		if fw := find(firewalls, "name", r.PathValue("name")); fw != nil {
			return http.StatusOK, fw
		}
		return http.StatusNotFound, missing
	})
	for _, method := range []string{"PATCH", "PUT"} {
		handle(method+" "+compute+"/global/firewalls/{name}", func(r *http.Request, body object) (int, any) {
			fw := find(firewalls, "name", r.PathValue("name"))
			if fw == nil {
				return http.StatusNotFound, missing
			}
			for k, v := range body {
				fw[k] = v
			}
			return http.StatusOK, operation(strconv.Itoa(newID()))
		})
	}
	show("GET "+compute+"/global/operations/{name}", func() any { return operation("done") })
	show("POST "+compute+"/global/operations/{name}/wait", func() any { return operation("done") })
	show("GET "+compute+"/aggregated/instances", func() any {
		return object{"items": object{"zones/europe-west1-b": object{"instances": parse(`[{"id": "201", "name": "web", "networkInterfaces": [{"accessConfigs": [{"natIP": "203.0.113.10"}]}], "tags": {}}]`)}}}
	})
	mux.HandleFunc("POST compute.googleapis.com/batch/compute/v1", batch)

	const account = "deploy@shop.iam.gserviceaccount.com"
	keys := parse(`[
		{"name": "projects/shop/serviceAccounts/` + account + `/keys/0123456789abcdef0123456789abcdef01234567", "keyType": "USER_MANAGED", "keyOrigin": "GOOGLE_PROVIDED", "keyAlgorithm": "KEY_ALG_RSA_2048", "validAfterTime": "2025-11-02T09:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z"},
		{"name": "projects/shop/serviceAccounts/` + account + `/keys/89abcdef0123456789abcdef0123456789abcdef", "keyType": "USER_MANAGED", "keyOrigin": "GOOGLE_PROVIDED", "keyAlgorithm": "KEY_ALG_RSA_2048", "validAfterTime": "` + time.Now().UTC().Format(time.RFC3339) + `", "validBeforeTime": "9999-12-31T23:59:59Z"}]`)
	show("GET "+iam+"/serviceAccounts", func() any {
		return object{"accounts": []object{{"name": "projects/shop/serviceAccounts/" + account, "projectId": "shop", "email": account, "displayName": "deploy"}}}
	})
	const anyProject = "iam.googleapis.com/v1/projects/{project}/serviceAccounts/" + account + "/keys" // gcloud asks for the project "-"
	show("GET "+anyProject, func() any { return object{"keys": keys} })
	show("GET "+iam+"/locations/global/workloadIdentityPools", func() any { return object{} })
	handle("POST "+anyProject+"/{verb}", func(r *http.Request, _ object) (int, any) {
		id, verb, _ := strings.Cut(r.PathValue("verb"), ":")
		key := find(keys, "name", "projects/shop/serviceAccounts/"+account+"/keys/"+id)
		if key == nil {
			return http.StatusNotFound, missing
		}
		if key["disabled"] = true; verb == "enable" {
			delete(key, "disabled")
		}
		return http.StatusOK, object{}
	})
}

// batch answers several requests that gcloud packs into one.
func batch(w http.ResponseWriter, r *http.Request) {
	_, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var out bytes.Buffer
	answers := multipart.NewWriter(&out)
	for parts := multipart.NewReader(r.Body, params["boundary"]); ; {
		part, err := parts.NextPart()
		if err != nil {
			break
		}
		req, err := http.ReadRequest(bufio.NewReader(io.MultiReader(part, strings.NewReader("\r\n\r\n"))))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Host = r.Host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		id := strings.Replace(part.Header.Get("Content-Id"), "<", "<response-", 1)
		answer, _ := answers.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/http"}, "Content-Id": {id}})
		fmt.Fprintf(answer, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", rec.Code, http.StatusText(rec.Code), rec.Body.Len(), rec.Body)
	}
	_ = answers.Close()
	w.Header().Set("Content-Type", "multipart/mixed; boundary="+answers.Boundary())
	_, _ = w.Write(out.Bytes())
}

/* ---------- docs.github.com/rest and docs.gitlab.com/api ---------- */

func codeHosts() {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB4Mlnte0sLhCFxkcjHWxXkjLc7vpKxsTDxt3KMQdkVn"
	const github = "api.github.com"
	keys := parse(`[{"id": 7, "key": "` + key + `", "url": "https://api.github.com/repos/shop/web/keys/7", "title": "web server", "verified": true, "created_at": "2026-01-10T08:00:00Z", "read_only": false, "added_by": "alice", "last_used": "2026-12-20T08:00:00Z", "enabled": true}]`)
	show("GET "+github+"/orgs/shop", func() any { return object{"login": "shop", "two_factor_requirement_enabled": true} })
	show("GET "+github+"/orgs/shop/members", func() any { return []object{{"login": "alice", "id": 1}} })
	show("GET "+github+"/orgs/shop/outside_collaborators", func() any { return []object{} })
	show("GET "+github+"/users/{name}/keys", func() any { return []object{} })
	show("GET "+github+"/orgs/shop/repos", func() any { return []object{{"name": "web", "full_name": "shop/web", "archived": false}} })
	show("GET "+github+"/repos/shop/web/keys", func() any { return keys })
	handle("DELETE "+github+"/repos/shop/web/keys/{id}", func(r *http.Request, _ object) (int, any) {
		i := slices.IndexFunc(keys, func(o object) bool { return fmt.Sprint(o["id"]) == r.PathValue("id") })
		if i < 0 {
			return http.StatusNotFound, object{"message": "Not Found", "status": "404"}
		}
		keys = slices.Delete(keys, i, i+1)
		return http.StatusNoContent, nil
	})
	handle("POST "+github+"/repos/shop/web/keys", func(_ *http.Request, body object) (int, any) {
		if find(keys, "key", fmt.Sprint(body["key"])) != nil {
			return http.StatusUnprocessableEntity, object{"message": "key is already in use", "status": "422"}
		}
		readOnly, _ := body["read_only"].(bool)
		made := object{"id": newID(), "key": body["key"], "title": body["title"], "read_only": readOnly, "verified": true, "enabled": true}
		keys = append(keys, made)
		return http.StatusCreated, made
	})

	const gitlab = "gitlab.com/api/v4"
	group := object{"id": 9, "path": "shop", "full_path": "shop", "require_two_factor_authentication": false, "two_factor_grace_period": 48}
	deployKeys := parse(`[{"id": 5, "title": "web server", "key": "` + key + `", "fingerprint": "", "created_at": "2026-01-10T08:00:00Z", "can_push": true}]`)
	show("GET "+gitlab+"/groups/shop", func() any { return group })
	handle("PUT "+gitlab+"/groups/shop", func(_ *http.Request, body object) (int, any) {
		for k, v := range body {
			if _, known := group[k]; !known {
				return http.StatusBadRequest, object{"error": k + " is not a setting"}
			}
			group[k] = v
		}
		return http.StatusOK, group
	})
	show("GET "+gitlab+"/groups/shop/members/all", func() any {
		return []object{{"id": 21, "username": "alice", "name": "Alice", "state": "active", "access_level": 50}, {"id": 22, "username": "bob", "name": "Bob", "state": "active", "access_level": 30}}
	})
	handle("GET "+gitlab+"/users/{id}", func(r *http.Request, _ object) (int, any) {
		id, _ := strconv.Atoi(r.PathValue("id"))
		return http.StatusOK, object{"id": id, "two_factor_enabled": id != 21, "state": "active"}
	})
	show("GET "+gitlab+"/users/{id}/keys", func() any { return []object{} })
	show("GET "+gitlab+"/groups/shop/projects", func() any { return []object{{"id": 3, "path_with_namespace": "shop/web"}} })
	show("GET "+gitlab+"/projects/{project}/deploy_keys", func() any { return deployKeys })
	handle("PUT "+gitlab+"/projects/{project}/deploy_keys/5", func(r *http.Request, body object) (int, any) {
		if p := r.PathValue("project"); p != "shop/web" && p != "3" {
			return http.StatusNotFound, object{"message": "404 Project Not Found"}
		}
		deployKeys[0]["can_push"] = body["can_push"]
		return http.StatusOK, deployKeys[0]
	})
}

/* ---------- developer.okta.com/docs/api ---------- */

func okta() {
	const api = "shop.okta.com/api/v1"
	handle("GET "+api+"/users", func(r *http.Request, _ object) (int, any) {
		// Without a filter Okta leaves out who has left.
		id, name, status := "00u1", "alice@example.com", "ACTIVE"
		if strings.Contains(r.URL.Query().Get("filter"), "DEPROVISIONED") {
			id, name, status = "00u2", "dave@example.com", "DEPROVISIONED"
		}
		return http.StatusOK, []object{{"id": id, "status": status, "profile": object{"login": name, "email": name}}}
	})
	show("GET "+api+"/users/{id}/roles", func() any { return []object{} })
	show("GET "+api+"/users/{id}/factors", func() any { return []object{} })
}

/* ---------- AWS ---------- */

// amazon passes requests on to moto, which says of every key that it was made today, and makes the year 2025 of it.
func amazon(moto string) {
	to, err := url.Parse("http://" + moto)
	if err != nil {
		log.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(to)
			r.Out.Host = r.In.Host
			r.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(resp *http.Response) error {
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				return err
			}
			raw = regexp.MustCompile(`<CreateDate>\d{4}`).ReplaceAll(raw, []byte("<CreateDate>2025"))
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
			resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))
			return nil
		},
	}
	for _, name := range []string{"iam", "ec2.eu-central-1", "sts", "sts.eu-central-1"} {
		mux.Handle(name+".amazonaws.com/", proxy)
	}
}

func main() {
	hetzner()
	digitalOcean()
	vultr()
	google()
	codeHosts()
	okta()
	amazon(os.Args[1])
	log.Fatal(http.ListenAndServeTLS(":443", os.Args[2]+".crt", os.Args[2]+".key", mux))
}
