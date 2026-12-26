package core

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// ServiceKind says what somebody finds behind the port of a service.
type ServiceKind string

const (
	ServiceDatabase   ServiceKind = "database"   // the data of programs
	ServiceStore      ServiceKind = "store"      // the same in a cache, a queue, a search index or a registry
	ServiceFiles      ServiceKind = "files"      // files of the server
	ServiceControl    ServiceKind = "control"    // runs programs on the server
	ServiceDesktop    ServiceKind = "desktop"    // the screen of the server
	ServiceAdmin      ServiceKind = "admin"      // the page of an administrator
	ServiceMonitoring ServiceKind = "monitoring" // how the server is doing
	ServiceApp        ServiceKind = "app"        // something for everybody with an account
	ServiceWeb        ServiceKind = "web"        // sites for everybody, which is no problem
	ServiceSSH        ServiceKind = "ssh"        // has rules of its own
)

// ServiceLogin says whether a service asks who is there.
type ServiceLogin int

const (
	LoginOn   ServiceLogin = iota // unless somebody turns it off
	LoginOff                      // only when somebody turns it on
	LoginNone                     // never, its protocol has no login
)

// Service is a program that listens on the network: how to recognise it, and what a stranger can do with it.
type Service struct {
	Slug    string // names it in facts, evidence and fingerprints
	Display string
	Kind    ServiceKind

	Login ServiceLogin
	// LoginSince is the major version from which the service asks for a login by itself.
	LoginSince int
	// CertificatePorts are the ports on which a service without a login asks for a certificate of the client.
	CertificatePorts []int
	// LoginSettings are options and environment variables that turn the login on, OpenSettings those that turn it
	// off. An entry with a value (NAME=true) counts only with that value.
	LoginSettings []string
	OpenSettings  []string
	// LoginInData says that the data it stores can turn the login on too. The audit does not look there.
	LoginInData bool

	// Names are what its processes, units and packages are called, and the script, archive or class a runtime starts.
	// The slug is one of them. A name that ends in a dot is the package of a Java class.
	Names []string
	// Images are the names of its container images, with the part before the slash where the name alone says too
	// little. The slug is one of them.
	Images []string
	// Runtime runs the service when its process does not carry its name: java, node, python, erlang, php, perl.
	Runtime string

	// Ports are the ports it uses unless somebody changes them, the main one first. UDP are those of them it also
	// answers over UDP.
	Ports []int
	UDP   []int
	// Public are ports of the same program that are meant for strangers. OnlyPorts says that all but Ports are.
	Public    []int
	OnlyPorts bool
	// ImagePorts are its ports in a container, for an image that holds other programs too. With 80 among them, it shares
	// that port with the sites of its owner.
	ImagePorts []int
	// Peers says that a port with the same number over TCP and UDP is for other machines that share files.
	Peers bool

	// Shell says that its page is a way into the server, maybe the only one its owner has: it opens a terminal or a desktop,
	// runs commands, or manages containers or virtual machines.
	Shell bool
	// Severity on the internet, where the kind and the login do not tell it.
	Severity RiskLevel
	Impact   ImpactLevel

	// Hostnames are the DNS labels a reverse proxy publishes it under. They name it where nothing else tells what a
	// proxy passes requests on to.
	Hostnames []string
	// AI marks the self-hosted AI services. Ecosystem and Package name the upstream package in OSV.
	AI        bool
	Ecosystem string
	Package   string
}

// Services are the programs KYUU knows by name. Everything that names a service, judges its exposure or explains the
// fix reads this list.
var Services = []Service{
	// Databases. Who gets in reads and changes everything in them.
	{Slug: "redis", Display: "Redis", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{6379, 6380}, Names: words("redis-server redis-stack-server"),
		Images: words("redis-stack redis-stack-server redis-cluster"), LoginSettings: words("--requirepass REDIS_PASSWORD"), OpenSettings: words("ALLOW_EMPTY_PASSWORD")},
	{Slug: "valkey", Display: "Valkey", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{6379}, Names: words("valkey-server"), LoginSettings: words("--requirepass VALKEY_PASSWORD"),
		OpenSettings: words("ALLOW_EMPTY_PASSWORD")},
	{Slug: "keydb", Display: "KeyDB", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{6379}, Names: words("keydb-server"), LoginSettings: words("--requirepass KEYDB_PASSWORD"),
		OpenSettings: words("ALLOW_EMPTY_PASSWORD")},
	{Slug: "dragonfly", Display: "Dragonfly", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{6379}, LoginSettings: words("--requirepass DFLY_requirepass DFLY_PASSWORD")},
	{Slug: "postgresql", Display: "PostgreSQL", Kind: ServiceDatabase, Ports: []int{5432}, Names: words("postgres postmaster postgresql-server"),
		Images: words("postgres postgis timescaledb timescaledb-ha pgvector"), OpenSettings: words("POSTGRES_HOST_AUTH_METHOD=trust")},
	{Slug: "pgbouncer", Display: "PgBouncer", Kind: ServiceDatabase, Ports: []int{6432}},
	{Slug: "mysql", Display: "MySQL", Kind: ServiceDatabase, Ports: []int{3306, 33060}, Names: words("mysqld mysqld_safe mysql-server mysql-community-server percona-server percona-server-server"),
		Images: words("mysql-server percona percona-server"), LoginSettings: words("MYSQL_ROOT_PASSWORD MYSQL_ROOT_PASSWORD_FILE MYSQL_RANDOM_ROOT_PASSWORD"),
		OpenSettings: words("MYSQL_ALLOW_EMPTY_PASSWORD ALLOW_EMPTY_PASSWORD")},
	{Slug: "mariadb", Display: "MariaDB", Kind: ServiceDatabase, Ports: []int{3306}, Names: words("mariadbd mariadbd-safe mariadb-server"),
		LoginSettings: words("MARIADB_ROOT_PASSWORD MARIADB_ROOT_PASSWORD_FILE MARIADB_RANDOM_ROOT_PASSWORD MYSQL_ROOT_PASSWORD MYSQL_ROOT_PASSWORD_FILE MYSQL_RANDOM_ROOT_PASSWORD"),
		OpenSettings:  words("MARIADB_ALLOW_EMPTY_ROOT_PASSWORD MYSQL_ALLOW_EMPTY_PASSWORD ALLOW_EMPTY_PASSWORD")},
	{Slug: "mongodb", Display: "MongoDB", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{27017, 27018, 27019}, Names: words("mongo mongod mongos mongodb-org mongodb-org-server"),
		Images:        words("mongo mongodb-community-server mongodb-enterprise-server percona-server-mongodb"),
		LoginSettings: words("--auth --keyFile MONGO_INITDB_ROOT_USERNAME MONGO_INITDB_ROOT_USERNAME_FILE MONGODB_ROOT_PASSWORD MONGODB_INITDB_ROOT_USERNAME"),
		OpenSettings:  words("ALLOW_EMPTY_PASSWORD")},
	{Slug: "sql-server", Display: "SQL Server", Kind: ServiceDatabase, Ports: []int{1433}, Names: words("sqlservr mssql-server"), Images: words("mssql/server azure-sql-edge")},
	{Slug: "oracle-database", Display: "Oracle Database", Kind: ServiceDatabase, Ports: []int{1521}, Names: words("tnslsnr"), Images: words("oracle-xe oracle-free database/free database/express database/enterprise")},
	{Slug: "clickhouse", Display: "ClickHouse", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{8123, 9000, 9004, 9005, 9009}, Names: words("clickhouse-server"),
		Images: words("clickhouse-server"), LoginSettings: words("CLICKHOUSE_PASSWORD CLICKHOUSE_PASSWORD_FILE")},
	{Slug: "cassandra", Display: "Cassandra", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{9042, 7000, 7001, 7199, 9160}, Names: words("org.apache.cassandra."), Runtime: "java"},
	{Slug: "scylla", Display: "ScyllaDB", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{9042, 7000, 7001, 9160, 9180, 10000}, Names: words("scylla-server")},
	{Slug: "couchdb", Display: "CouchDB", Kind: ServiceDatabase, Ports: []int{5984}, Runtime: "erlang"},
	{Slug: "influxdb", Display: "InfluxDB", Kind: ServiceDatabase, Login: LoginOff, LoginSince: 2, Ports: []int{8086, 8088}, Names: words("influxd influxdb2 influxdb3"), LoginSettings: words("INFLUXDB_HTTP_AUTH_ENABLED")},
	{Slug: "neo4j", Display: "Neo4j", Kind: ServiceDatabase, Ports: []int{7687, 7474, 7473}, Names: words("org.neo4j. com.neo4j."), Runtime: "java", OpenSettings: words("NEO4J_AUTH=none")},
	{Slug: "tidb", Display: "TiDB", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{4000, 10080}, Names: words("tidb-server")},
	{Slug: "oceanbase", Display: "OceanBase", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{2881, 2882}, Images: words("oceanbase-ce")},
	{Slug: "tdengine", Display: "TDengine", Kind: ServiceDatabase, Ports: []int{6030, 6041}, Names: words("taosd taosadapter")},
	{Slug: "dameng", Display: "DM8", Kind: ServiceDatabase, Ports: []int{5236}, Names: words("dmserver")},
	{Slug: "milvus", Display: "Milvus", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{19530, 9091}},
	{Slug: "qdrant", Display: "Qdrant", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{6333, 6334}, LoginSettings: words("QDRANT__SERVICE__API_KEY")},
	{Slug: "chroma", Display: "Chroma", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{8000}, Names: words("chromadb")},
	{Slug: "questdb", Display: "QuestDB", Kind: ServiceDatabase, Login: LoginOff, Ports: []int{9000, 8812, 9009, 9003}, Names: words("io.questdb."), Runtime: "java", LoginSettings: words("QDB_HTTP_USER"), LoginInData: true},
	{Slug: "openldap", Display: "OpenLDAP", Kind: ServiceDatabase, Ports: []int{389, 636}, Names: words("slapd"), Images: words("openldap")},

	// Caches, queues, search, settings and storage of programs.
	{Slug: "memcached", Display: "Memcached", Kind: ServiceStore, Login: LoginOff, Ports: []int{11211}, UDP: []int{11211}, LoginSettings: words("-S --enable-sasl -Y --auth-file MEMCACHED_USERNAME")},
	{Slug: "elasticsearch", Display: "Elasticsearch", Kind: ServiceStore, Login: LoginOff, LoginSince: 8, Ports: []int{9200, 9300}, Names: words("org.elasticsearch."), Images: words("elasticsearch-oss"), Runtime: "java",
		LoginSettings: words("xpack.security.enabled=true"), OpenSettings: words("xpack.security.enabled=false")},
	{Slug: "opensearch", Display: "OpenSearch", Kind: ServiceStore, Ports: []int{9200, 9300, 9600}, Names: words("org.opensearch."), Runtime: "java",
		OpenSettings: words("DISABLE_SECURITY_PLUGIN=true plugins.security.disabled=true")},
	{Slug: "etcd", Display: "etcd", Kind: ServiceStore, Login: LoginOff, Ports: []int{2379, 2380}, Names: words("etcd-server"), LoginSettings: words("--client-cert-auth ETCD_CLIENT_CERT_AUTH ETCD_ROOT_PASSWORD"), LoginInData: true},
	{Slug: "consul", Display: "Consul", Kind: ServiceStore, Login: LoginOff, Ports: []int{8500, 8502, 8300, 8301, 8302, 8600}, UDP: []int{8301, 8302, 8600}},
	{Slug: "zookeeper", Display: "ZooKeeper", Kind: ServiceStore, Login: LoginOff, Ports: []int{2181, 2888, 3888}, Names: words("org.apache.zookeeper."), Images: words("cp-zookeeper"), Runtime: "java"},
	{Slug: "kafka", Display: "Kafka", Kind: ServiceStore, Login: LoginOff, Ports: []int{9092, 9093, 9094}, Names: words("kafka. org.apache.kafka."), Images: words("cp-kafka kafka-native"), Runtime: "java"},
	{Slug: "redpanda", Display: "Redpanda", Kind: ServiceStore, Login: LoginOff, Ports: []int{9092, 9644, 8082, 8081}},
	{Slug: "pulsar", Display: "Pulsar", Kind: ServiceStore, Login: LoginOff, Ports: []int{6650, 8080}, Names: words("org.apache.pulsar."), Images: words("pulsar-all"), Runtime: "java"},
	{Slug: "rocketmq", Display: "RocketMQ", Kind: ServiceStore, Login: LoginOff, Ports: []int{9876, 10911, 10909, 10912}, Names: words("org.apache.rocketmq."), Runtime: "java"},
	{Slug: "rabbitmq", Display: "RabbitMQ", Kind: ServiceStore, Ports: []int{15672, 5672, 5671, 25672, 15692, 61613}, Names: words("rabbitmq-server"), Images: words("rabbitmq-server"), Runtime: "erlang"},
	{Slug: "activemq", Display: "ActiveMQ", Kind: ServiceStore, Ports: []int{8161, 61616, 5672, 61613, 61614}, Names: words("org.apache.activemq."), Images: words("activemq-classic activemq-artemis"), Runtime: "java"},
	{Slug: "nats", Display: "NATS", Kind: ServiceStore, Login: LoginOff, Ports: []int{4222, 6222, 8222}, Names: words("nats-server"), LoginSettings: words("--user --pass --auth")},
	{Slug: "nacos", Display: "Nacos", Kind: ServiceStore, Login: LoginOff, LoginSince: 3, Ports: []int{8848, 9848, 9849, 7848}, Names: words("nacos-server rnacos com.alibaba.nacos."), Images: words("nacos-server rnacos"),
		Runtime: "java", LoginSettings: words("NACOS_AUTH_ENABLE=true")},
	{Slug: "solr", Display: "Solr", Kind: ServiceStore, Login: LoginOff, Ports: []int{8983}, Names: words("org.apache.solr."), Runtime: "java"},
	{Slug: "meilisearch", Display: "Meilisearch", Kind: ServiceStore, Login: LoginOff, Ports: []int{7700}, LoginSettings: words("--master-key MEILI_MASTER_KEY")},
	{Slug: "docker-registry", Display: "Docker Registry", Kind: ServiceStore, Login: LoginOff, Ports: []int{5000}, Names: words("docker-distribution"), Images: words("registry"), LoginSettings: words("REGISTRY_AUTH")},
	{Slug: "seaweedfs", Display: "SeaweedFS", Kind: ServiceStore, Login: LoginOff, Ports: []int{9333, 8888, 8080, 8333, 19333, 18888, 18080}, Names: words("weed")},
	{Slug: "fastdfs", Display: "FastDFS", Kind: ServiceStore, Login: LoginNone, Ports: []int{22122, 23000}, OnlyPorts: true, Names: words("fdfs_trackerd fdfs_storaged")},
	{Slug: "vault", Display: "Vault", Kind: ServiceStore, Ports: []int{8200, 8201}},

	// Files.
	{Slug: "nfs", Display: "NFS", Kind: ServiceFiles, Ports: []int{2049, 20048}, UDP: []int{2049, 20048}, OnlyPorts: true, Names: words("nfsd rpc.mountd nfs-server nfs-kernel-server"), Images: words("nfs-server")},
	{Slug: "samba", Display: "SMB", Kind: ServiceFiles, Ports: []int{445, 139}, Names: words("smbd")},
	{Slug: "rsync", Display: "rsync", Kind: ServiceFiles, Login: LoginOff, Severity: RiskHigh, Ports: []int{873}, Names: words("rsyncd rsync-daemon"), Images: words("rsyncd rsync-server")},
	{Slug: "ftp", Display: "FTP", Kind: ServiceFiles, Severity: RiskMedium, Ports: []int{21, 990}, OnlyPorts: true, Names: words("vsftpd pure-ftpd proftpd"), Images: words("vsftpd pure-ftpd proftpd ftpd-server")},
	{Slug: "python-http-server", Display: "Python http.server", Kind: ServiceFiles, Login: LoginOff, Severity: RiskHigh, Ports: []int{8000}, Names: words("http.server simplehttpserver"), Runtime: "python"},

	// Control of the server: who gets in runs programs, mostly as root.
	{Slug: "docker-api", Display: "Docker API", Kind: ServiceControl, Login: LoginNone, CertificatePorts: []int{2376}, Ports: []int{2375, 2376}, Names: words("dockerd docker docker-ce docker.io moby-engine"), Images: words("docker docker-socket-proxy"),
		Public: []int{2377, 7946, 9323}},
	{Slug: "kubernetes", Display: "Kubernetes", Kind: ServiceControl, Severity: RiskMedium, Ports: []int{6443, 10250, 10255, 16443, 9345}, OnlyPorts: true,
		Names: words("kube-apiserver kubelet kubelite k3s k3s-server k3s-agent k0s rke2 rke2-server"), Images: words("k3s kube-apiserver kindest/node kicbase")},
	{Slug: "portainer", Display: "Portainer", Kind: ServiceControl, Shell: true, Ports: []int{9443, 9000, 8000}, Images: words("portainer-ce portainer-ee"), Hostnames: words("portainer")},
	{Slug: "portainer-agent", Display: "Portainer Agent", Kind: ServiceControl, Ports: []int{9001}, Images: words("portainer/agent")},
	{Slug: "coolify", Display: "Coolify", Kind: ServiceControl, Shell: true, Ports: []int{8000, 8080}, Names: words("coolify-panel"), Hostnames: words("coolify")},
	{Slug: "dokploy", Display: "Dokploy", Kind: ServiceControl, Shell: true, Ports: []int{3000}, Names: words("dokploy-panel"), Hostnames: words("dokploy")},
	{Slug: "dockge", Display: "Dockge", Kind: ServiceControl, Shell: true, Ports: []int{5001}, Runtime: "node"},
	{Slug: "rancher", Display: "Rancher", Kind: ServiceControl, Shell: true, Ports: []int{443, 80}},
	{Slug: "kubernetes-dashboard", Display: "Kubernetes Dashboard", Kind: ServiceControl, Shell: true, Ports: []int{8443}, Names: words("k8s-dashboard"), Images: words("kubernetesui/dashboard")},
	{Slug: "argocd", Display: "Argo CD", Kind: ServiceControl, Shell: true, Ports: []int{8080}, Names: words("argocd-server argo-cd")},
	{Slug: "1panel", Display: "1Panel", Kind: ServiceControl, Shell: true, Names: words("1panel-core 1panel-agent")},
	{Slug: "bt-panel", Display: "BT Panel", Kind: ServiceControl, Shell: true, Ports: []int{8888, 7800}, Names: words("aapanel"), Images: words("baota aapanel btpanel")},
	{Slug: "webmin", Display: "Webmin", Kind: ServiceControl, Shell: true, Ports: []int{10000, 20000}, Names: words("miniserv usermin"), Runtime: "perl"},
	{Slug: "cockpit", Display: "Cockpit", Kind: ServiceControl, Shell: true, Ports: []int{9090}, Names: words("cockpit-tls cockpit-ws")},
	{Slug: "cyberpanel", Display: "CyberPanel", Kind: ServiceControl, Shell: true, Ports: []int{8090}, Names: words("lscpd")},
	{Slug: "hestiacp", Display: "HestiaCP", Kind: ServiceControl, Shell: true, Ports: []int{8083}, Names: words("hestia hestia-nginx")},
	{Slug: "plesk", Display: "Plesk", Kind: ServiceControl, Shell: true, Ports: []int{8443, 8880}, Names: words("sw-cp-serverd sw-cp-server")},
	{Slug: "cpanel", Display: "cPanel", Kind: ServiceControl, Shell: true, Ports: []int{2087, 2083, 2086, 2082}, Names: words("cpsrvd")},
	{Slug: "directadmin", Display: "DirectAdmin", Kind: ServiceControl, Shell: true, Ports: []int{2222}},
	{Slug: "proxmox", Display: "Proxmox VE", Kind: ServiceControl, Shell: true, Ports: []int{8006}, Names: []string{"pveproxy", "pveproxy worker", "pve-manager"}, Runtime: "perl"},
	{Slug: "casaos", Display: "CasaOS", Kind: ServiceControl, Shell: true, Ports: []int{80}, Names: words("casaos-gateway")},
	{Slug: "easypanel", Display: "Easypanel", Kind: ServiceControl, Shell: true, Ports: []int{3000}, Runtime: "node"},
	{Slug: "caprover", Display: "CapRover", Kind: ServiceControl, Shell: true, Ports: []int{3000}, Runtime: "node"},
	{Slug: "komodo", Display: "Komodo", Kind: ServiceControl, Shell: true, Ports: []int{9120}, Names: words("komodo-core"), Images: words("komodo-core")},
	{Slug: "jumpserver", Display: "JumpServer", Kind: ServiceControl, Shell: true, Ports: []int{80, 443, 2222}, Images: words("jms_all jumpserver/web jumpserver/core jumpserver/core-ce jumpserver/koko jumpserver/lion")},
	{Slug: "x-ui", Display: "x-ui", Kind: ServiceControl, Ports: []int{2053, 54321}, Public: []int{2096}, Names: words("3x-ui"), Images: words("3x-ui")},
	{Slug: "s-ui", Display: "S-UI", Kind: ServiceControl, Ports: []int{2095}, Public: []int{2096}, OnlyPorts: true, Names: words("sui")},
	{Slug: "jupyter", Display: "Jupyter", Kind: ServiceControl, Shell: true, Ports: []int{8888}, Names: words("jupyter-lab jupyter-notebook jupyter-server jupyterhub jupyterlab"),
		Images: words("base-notebook minimal-notebook scipy-notebook datascience-notebook tensorflow-notebook pytorch-notebook pyspark-notebook all-spark-notebook jupyterhub jupyterlab"), Runtime: "python",
		LoginSettings: words("--NotebookApp.password --ServerApp.password"), OpenSettings: words("--NotebookApp.token= --ServerApp.token= --IdentityProvider.token=")},
	{Slug: "zeppelin", Display: "Zeppelin", Kind: ServiceControl, Shell: true, Login: LoginOff, Ports: []int{8080}, Names: words("org.apache.zeppelin."), Runtime: "java"},
	{Slug: "rstudio", Display: "RStudio", Kind: ServiceControl, Shell: true, Ports: []int{8787}, Names: words("rserver rstudio-server"), Images: words("rocker/tidyverse rocker/verse rocker/geospatial"), OpenSettings: words("DISABLE_AUTH=true")},
	{Slug: "code-server", Display: "code-server", Kind: ServiceControl, Shell: true, Ports: []int{8080, 8443}, Names: words("openvscode-server"), Images: words("openvscode-server"), Runtime: "node", OpenSettings: words("--auth=none")},
	{Slug: "ttyd", Display: "ttyd", Kind: ServiceControl, Shell: true, Login: LoginOff, Ports: []int{7681}, LoginSettings: words("--credential -c")},
	{Slug: "gotty", Display: "GoTTY", Kind: ServiceControl, Shell: true, Login: LoginOff, Ports: []int{8080}, LoginSettings: words("--credential -c")},
	{Slug: "jenkins", Display: "Jenkins", Kind: ServiceControl, Shell: true, Ports: []int{8080, 50000}, Runtime: "java"},
	{Slug: "teamcity", Display: "TeamCity", Kind: ServiceControl, Shell: true, Ports: []int{8111}, Names: words("jetbrains.buildServer."), Images: words("teamcity-server"), Runtime: "java"},
	{Slug: "xxl-job", Display: "XXL-JOB", Kind: ServiceControl, Shell: true, Ports: []int{8080}, Names: words("xxl-job-admin com.xxl.job."), Images: words("xxl-job-admin"), Runtime: "java"},
	{Slug: "dolphinscheduler", Display: "DolphinScheduler", Kind: ServiceControl, Shell: true, Ports: []int{12345}, Names: words("org.apache.dolphinscheduler."), Images: words("dolphinscheduler-standalone-server dolphinscheduler-api"), Runtime: "java"},
	{Slug: "qinglong", Display: "QingLong", Kind: ServiceControl, Shell: true, Ports: []int{5700}, Runtime: "node"},
	{Slug: "crawlab", Display: "Crawlab", Kind: ServiceControl, Shell: true, Ports: []int{8080}},
	{Slug: "scrapyd", Display: "Scrapyd", Kind: ServiceControl, Login: LoginOff, Ports: []int{6800}, Runtime: "python"},
	{Slug: "semaphore-ui", Display: "Semaphore UI", Kind: ServiceControl, Shell: true, Ports: []int{3000}, Images: words("semaphoreui/semaphore ansiblesemaphore/semaphore")},
	{Slug: "rundeck", Display: "Rundeck", Kind: ServiceControl, Shell: true, Ports: []int{4440}, Names: words("rundeckd"), Runtime: "java"},
	{Slug: "airflow", Display: "Airflow", Kind: ServiceControl, Ports: []int{8080}, Runtime: "python"},
	{Slug: "n8n", Display: "n8n", Kind: ServiceControl, Shell: true, Ports: []int{5678}, Runtime: "node"},
	{Slug: "node-red", Display: "Node-RED", Kind: ServiceControl, Shell: true, Login: LoginOff, Ports: []int{1880}, Names: words("nodered"), Runtime: "node"},
	{Slug: "flowise", Display: "Flowise", Kind: ServiceControl, Shell: true, Login: LoginOff, LoginSince: 3, Ports: []int{3000}, Runtime: "node", LoginSettings: words("FLOWISE_USERNAME")},
	{Slug: "langflow", Display: "Langflow", Kind: ServiceControl, Shell: true, Login: LoginOff, Ports: []int{7860}, Runtime: "python", LoginSettings: words("LANGFLOW_AUTO_LOGIN=false")},
	{Slug: "flink", Display: "Flink", Kind: ServiceControl, Login: LoginNone, Ports: []int{8081, 6123}, Names: words("org.apache.flink."), Runtime: "java"},
	{Slug: "spark", Display: "Spark", Kind: ServiceControl, Login: LoginOff, Ports: []int{8080, 7077, 6066, 8081, 4040}, Names: words("org.apache.spark."), Runtime: "java"},
	{Slug: "hadoop", Display: "Hadoop", Kind: ServiceControl, Login: LoginOff, Ports: []int{8088, 9870, 50070, 8032}, Names: words("org.apache.hadoop."), Images: words("hadoop-namenode hadoop-resourcemanager"), Runtime: "java"},
	{Slug: "ray", Display: "Ray", Kind: ServiceControl, Login: LoginNone, Ports: []int{8265, 10001}, Names: words("raylet gcs_server"), Runtime: "python"},
	{Slug: "comfyui", Display: "ComfyUI", Kind: ServiceControl, Login: LoginOff, Ports: []int{8188}, Runtime: "python"},
	{Slug: "openclaw", Display: "OpenClaw", Kind: ServiceControl, Shell: true, Ports: []int{18789}, Names: words("openclaw-gateway moltbot clawdbot"), Images: words("moltbot clawdbot"), Runtime: "node"},
	{Slug: "aria2", Display: "aria2", Kind: ServiceControl, Login: LoginOff, Ports: []int{6800}, OnlyPorts: true, Names: words("aria2c"), Images: words("aria2-pro aria2-with-webui"), LoginSettings: words("--rpc-secret RPC_SECRET")},
	{Slug: "supervisor", Display: "Supervisor", Kind: ServiceControl, Login: LoginOff, Ports: []int{9001}, Names: words("supervisord"), Runtime: "python"},
	{Slug: "selenium", Display: "Selenium", Kind: ServiceControl, Login: LoginOff, Ports: []int{4444, 4442, 4443, 7900}, Names: words("selenium-server"),
		Images: words("selenium/hub standalone-chrome standalone-chromium standalone-firefox standalone-edge standalone-all-browsers"), Runtime: "java", LoginSettings: words("SE_ROUTER_USERNAME --username")},
	{Slug: "headless-shell", Display: "Chrome DevTools", Kind: ServiceControl, Login: LoginNone, Ports: []int{9222}, Names: words("headless_shell chrome-headless")},
	{Slug: "php-fpm", Display: "PHP-FPM", Kind: ServiceControl, Login: LoginNone, Ports: []int{9000}, Images: words("php"), ImagePorts: []int{9000}},
	{Slug: "node-inspector", Display: "Node.js inspector", Kind: ServiceControl, Login: LoginNone, Ports: []int{9229}, Runtime: "node"},
	{Slug: "jdwp", Display: "JDWP", Kind: ServiceControl, Login: LoginNone, Ports: []int{5005}, Runtime: "java"},

	// The desktop of the server.
	{Slug: "vnc", Display: "VNC", Kind: ServiceDesktop, Shell: true, Ports: []int{5901, 5900, 5902, 5903, 6080, 6901},
		Names:  words("xvnc xtigervnc xtightvnc x11vnc xrealvnc wayvnc vino-server vncserver tigervncserver tightvncserver vncserver-x11-core websockify novnc"),
		Images: words("novnc docker-ubuntu-vnc-desktop ubuntu-desktop-lxde-vnc")},
	{Slug: "xrdp", Display: "RDP", Kind: ServiceDesktop, Shell: true, Ports: []int{3389}},
	{Slug: "x11", Display: "X11", Kind: ServiceDesktop, Ports: []int{6000, 6001}, Names: words("xorg")},
	{Slug: "webtop", Display: "Webtop", Kind: ServiceDesktop, Shell: true, Login: LoginOff, Ports: []int{3000, 3001}, LoginSettings: words("PASSWORD")},
	{Slug: "guacamole", Display: "Guacamole", Kind: ServiceDesktop, Shell: true, Ports: []int{8080, 4822}, Names: words("guacd"), Images: words("guacd")},

	// Pages of administrators.
	{Slug: "phpmyadmin", Display: "phpMyAdmin", Kind: ServiceAdmin, Ports: []int{888, 8080}, Runtime: "php"},
	{Slug: "adminer", Display: "Adminer", Kind: ServiceAdmin, Ports: []int{8080}, Runtime: "php"},
	{Slug: "cloudbeaver", Display: "CloudBeaver", Kind: ServiceAdmin, Ports: []int{8978}, Images: words("cloudbeaver-ee"), Runtime: "java"},
	{Slug: "bytebase", Display: "Bytebase", Kind: ServiceAdmin, Ports: []int{8080}},
	{Slug: "dbgate", Display: "DbGate", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{3000}, Runtime: "node", LoginSettings: words("LOGIN OAUTH_AUTH AD_URL")},
	{Slug: "pgweb", Display: "pgweb", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8081}, LoginSettings: words("--auth-user PGWEB_AUTH_USER")},
	{Slug: "pgadmin", Display: "pgAdmin", Kind: ServiceAdmin, Ports: []int{5050}, Runtime: "python"},
	{Slug: "mongo-express", Display: "Mongo Express", Kind: ServiceAdmin, Ports: []int{8081}, Runtime: "node", OpenSettings: words("ME_CONFIG_BASICAUTH=false")},
	{Slug: "redis-insight", Display: "Redis Insight", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{5540, 8001}, Names: words("redisinsight"), Images: words("redisinsight"), Runtime: "node"},
	{Slug: "redis-commander", Display: "Redis Commander", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8081}, Runtime: "node", LoginSettings: words("HTTP_USER")},
	{Slug: "kafka-ui", Display: "Kafka UI", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8080}, Names: words("kafka-ui-api"), Runtime: "java"},
	{Slug: "kafdrop", Display: "Kafdrop", Kind: ServiceAdmin, Login: LoginNone, Ports: []int{9000}, Runtime: "java"},
	{Slug: "akhq", Display: "AKHQ", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8080}, Runtime: "java"},
	{Slug: "cmak", Display: "CMAK", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{9000}, Names: words("kafka-manager"), Images: words("kafka-manager"), Runtime: "java", LoginSettings: words("KAFKA_MANAGER_USERNAME")},
	{Slug: "redpanda-console", Display: "Redpanda Console", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8080}, Images: words("redpandadata/console")},
	{Slug: "kibana", Display: "Kibana", Kind: ServiceAdmin, Login: LoginOff, LoginSince: 8, Ports: []int{5601}, Runtime: "node"},
	{Slug: "opensearch-dashboards", Display: "OpenSearch Dashboards", Kind: ServiceAdmin, Ports: []int{5601}, Runtime: "node"},
	{Slug: "grafana", Display: "Grafana", Kind: ServiceAdmin, Ports: []int{3000}, Names: words("grafana-server grafana-enterprise"), Images: words("grafana-oss grafana-enterprise"), Hostnames: words("grafana")},
	{Slug: "minio", Display: "MinIO", Kind: ServiceAdmin, Ports: []int{9001}, Public: []int{9000}},
	{Slug: "rustfs", Display: "RustFS", Kind: ServiceAdmin, Ports: []int{9001}, Public: []int{9000}},
	{Slug: "nexus", Display: "Nexus Repository", Kind: ServiceAdmin, Ports: []int{8081}, Names: words("sonatype-nexus-repository org.sonatype.nexus."), Runtime: "java"},
	{Slug: "sonarqube", Display: "SonarQube", Kind: ServiceAdmin, Ports: []int{9000}, Names: words("org.sonar."), Runtime: "java"},
	{Slug: "superset", Display: "Superset", Kind: ServiceAdmin, Ports: []int{8088}, Runtime: "python"},
	{Slug: "metabase", Display: "Metabase", Kind: ServiceAdmin, Ports: []int{3000}, Runtime: "java"},
	{Slug: "sentinel-dashboard", Display: "Sentinel", Kind: ServiceAdmin, Ports: []int{8858, 8080}, Runtime: "java"},
	{Slug: "rocketmq-dashboard", Display: "RocketMQ Dashboard", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8080, 8082}, Images: words("rocketmq-console rocketmq-console-ng"), Runtime: "java"},
	{Slug: "emqx", Display: "EMQX", Kind: ServiceAdmin, Ports: []int{18083}, OnlyPorts: true, Images: words("emqx-enterprise"), Runtime: "erlang"},
	{Slug: "zabbix", Display: "Zabbix", Kind: ServiceAdmin, Shell: true, Ports: []int{10051, 8080}, Names: words("zabbix_server zabbix-server"),
		Images: words("zabbix-server-mysql zabbix-server-pgsql zabbix-web-nginx-mysql zabbix-web-nginx-pgsql zabbix-web-apache-mysql zabbix-web-apache-pgsql zabbix-appliance")},
	{Slug: "nginx-proxy-manager", Display: "Nginx Proxy Manager", Kind: ServiceAdmin, Ports: []int{81}, OnlyPorts: true, Images: words("nginx-proxy-manager-zh")},
	{Slug: "nginx-ui", Display: "Nginx UI", Kind: ServiceAdmin, Shell: true, Ports: []int{9000}, ImagePorts: []int{80, 9000}},
	{Slug: "nginxwebui", Display: "nginxWebUI", Kind: ServiceAdmin, Ports: []int{8080}, ImagePorts: []int{8080}, Runtime: "java"},
	{Slug: "apisix-dashboard", Display: "APISIX Dashboard", Kind: ServiceAdmin, Ports: []int{9000}},
	{Slug: "safeline", Display: "SafeLine", Kind: ServiceAdmin, Ports: []int{1443}, Images: words("safeline-mgt safeline-mgt-g")},
	{Slug: "frps", Display: "frp", Kind: ServiceAdmin, Ports: []int{7500}, OnlyPorts: true},
	{Slug: "nps-server", Display: "nps", Kind: ServiceAdmin, Ports: []int{8080, 8081}, OnlyPorts: true, Images: words("ffdfgdfg/nps yisier1/nps")},
	{Slug: "lucky-panel", Display: "Lucky", Kind: ServiceAdmin, Shell: true, Ports: []int{16601}, OnlyPorts: true, Images: words("gdy666/lucky")},
	{Slug: "ddns-go", Display: "DDNS-GO", Kind: ServiceAdmin, Ports: []int{9876}},
	{Slug: "wg-easy", Display: "wg-easy", Kind: ServiceAdmin, Login: LoginOff, LoginSince: 15, Ports: []int{51821}, Public: []int{51820}, Runtime: "node", LoginSettings: words("PASSWORD PASSWORD_HASH")},
	{Slug: "wireguard-ui", Display: "WireGuard UI", Kind: ServiceAdmin, Ports: []int{5000}},
	{Slug: "v2raya", Display: "v2rayA", Kind: ServiceAdmin, Ports: []int{2017}},
	{Slug: "clash", Display: "Clash", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{9090, 7890, 7891, 7893, 7897, 9097}, OnlyPorts: true, Names: words("mihomo clash-meta clash-linux-amd64 clash-linux-arm64 clash.meta verge-mihomo"), Images: words("mihomo clash-premium")},
	{Slug: "qbittorrent", Display: "qBittorrent", Kind: ServiceAdmin, Ports: []int{8080}, Public: []int{6881}, Peers: true, Names: words("qbittorrent-nox"), Images: words("qbittorrent-nox qbittorrentee qbittorrent-enhanced-edition")},
	{Slug: "transmission", Display: "Transmission", Kind: ServiceAdmin, Ports: []int{9091}, Public: []int{51413}, Peers: true, Names: words("transmission-daemon")},
	{Slug: "syncthing", Display: "Syncthing", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{8384}, Public: []int{22000}, Peers: true},
	{Slug: "deluge", Display: "Deluge", Kind: ServiceAdmin, Ports: []int{8112, 58846}, Public: []int{6881}, Peers: true, Names: words("deluge-web deluged")},
	{Slug: "xunlei", Display: "Xunlei", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{2345}, LoginSettings: words("XL_DASHBOARD_PASSWORD XL_BA_PASSWORD")},
	{Slug: "moviepilot", Display: "MoviePilot", Kind: ServiceAdmin, Ports: []int{3000, 3001}, Images: words("moviepilot-v2"), Runtime: "python"},
	{Slug: "nas-tools", Display: "NAStool", Kind: ServiceAdmin, Ports: []int{3000}, Images: words("nastools"), Runtime: "python"},
	{Slug: "sonarr", Display: "Sonarr", Kind: ServiceAdmin, Ports: []int{8989}},
	{Slug: "radarr", Display: "Radarr", Kind: ServiceAdmin, Ports: []int{7878}},
	{Slug: "prowlarr", Display: "Prowlarr", Kind: ServiceAdmin, Ports: []int{9696}},
	{Slug: "jackett", Display: "Jackett", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{9117}},
	{Slug: "bazarr", Display: "Bazarr", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{6767}, Runtime: "python"},
	{Slug: "duplicati", Display: "Duplicati", Kind: ServiceAdmin, Ports: []int{8200}, Names: words("duplicati-server")},
	{Slug: "kopia", Display: "Kopia", Kind: ServiceAdmin, Ports: []int{51515}, OpenSettings: words("--without-password")},
	{Slug: "filebrowser", Display: "File Browser", Kind: ServiceAdmin, Shell: true, Ports: []int{8080}},
	{Slug: "one-api", Display: "One API", Kind: ServiceAdmin, Ports: []int{3000}},
	{Slug: "new-api", Display: "New API", Kind: ServiceAdmin, Ports: []int{3000}},
	{Slug: "anythingllm", Display: "AnythingLLM", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{3001}, Runtime: "node", LoginSettings: words("AUTH_TOKEN")},
	{Slug: "xinference", Display: "Xinference", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{9997}, Names: words("xinference-local xinference-supervisor"), Runtime: "python"},
	{Slug: "localai", Display: "LocalAI", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{8080}, Names: words("local-ai"), Images: words("local-ai"), LoginSettings: words("LOCALAI_API_KEY")},
	{Slug: "stable-diffusion-webui", Display: "Stable Diffusion WebUI", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{7860}, Names: words("stable-diffusion-webui-forge"), Runtime: "python", LoginSettings: words("--gradio-auth")},
	{Slug: "text-generation-webui", Display: "Text Generation WebUI", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{7860, 5000}, Runtime: "python", LoginSettings: words("--gradio-auth")},
	{Slug: "celery-flower", Display: "Flower", Kind: ServiceAdmin, Login: LoginOff, Ports: []int{5555}, Images: words("mher/flower"), LoginSettings: words("FLOWER_BASIC_AUTH --basic_auth --basic-auth")},
	{Slug: "yapi", Display: "YApi", Kind: ServiceAdmin, Ports: []int{3000}, Runtime: "node"},
	{Slug: "teslamate", Display: "TeslaMate", Kind: ServiceAdmin, Login: LoginNone, Ports: []int{4000}, Runtime: "erlang"},

	// How the server is doing: nothing to break, plenty to learn.
	{Slug: "prometheus", Display: "Prometheus", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{9090}},
	{Slug: "alertmanager", Display: "Alertmanager", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{9093, 9094}, Names: words("prometheus-alertmanager")},
	{Slug: "node-exporter", Display: "node exporter", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{9100}, Names: words("node_exporter prometheus-node-exporter")},
	{Slug: "prometheus-exporter", Display: "Prometheus exporter", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{9104, 9113, 9115, 9121, 9182, 9187, 9256},
		Names: words("mysqld_exporter redis_exporter postgres_exporter mongodb_exporter blackbox_exporter snmp_exporter windows_exporter process-exporter nginx-prometheus-exporter " +
			"prometheus-mysqld-exporter prometheus-redis-exporter prometheus-postgres-exporter prometheus-blackbox-exporter prometheus-nginx-exporter"),
		Images: words("mysqld-exporter redis_exporter postgres-exporter mongodb_exporter blackbox-exporter snmp-exporter process-exporter nginx-prometheus-exporter elasticsearch-exporter")},
	{Slug: "cadvisor", Display: "cAdvisor", Kind: ServiceMonitoring, Login: LoginNone, Ports: []int{8080}},
	{Slug: "netdata", Display: "Netdata", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{19999}},
	{Slug: "glances", Display: "Glances", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{61208, 61209}, Runtime: "python"},
	{Slug: "dozzle", Display: "Dozzle", Kind: ServiceMonitoring, Shell: true, Login: LoginOff, Ports: []int{8080}, LoginSettings: words("--auth-provider DOZZLE_AUTH_PROVIDER")},
	{Slug: "loki", Display: "Loki", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{3100}},
	{Slug: "jaeger", Display: "Jaeger", Kind: ServiceMonitoring, Login: LoginNone, Ports: []int{16686}, Names: words("jaeger-all-in-one jaeger-query"), Images: words("jaegertracing/all-in-one jaeger-query")},
	{Slug: "zipkin", Display: "Zipkin", Kind: ServiceMonitoring, Login: LoginNone, Ports: []int{9411}, Images: words("zipkin-slim"), Runtime: "java"},
	{Slug: "skywalking", Display: "SkyWalking", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{8080, 12800, 11800}, Names: words("org.apache.skywalking."), Images: words("skywalking-ui skywalking-oap-server"), Runtime: "java"},
	{Slug: "victoria-metrics", Display: "VictoriaMetrics", Kind: ServiceMonitoring, Login: LoginOff, Ports: []int{8428}, Names: words("victoria-metrics-prod")},
	{Slug: "zabbix-agent", Display: "Zabbix agent", Kind: ServiceMonitoring, Ports: []int{10050}, Names: words("zabbix_agentd zabbix_agent2 zabbix-agent2"), Images: words("zabbix-agent2")},
	{Slug: "snmpd", Display: "SNMP", Kind: ServiceMonitoring, Ports: []int{161}, UDP: []int{161}},

	// For everybody with an account, and on the ports of websites a website.
	{Slug: "gitlab", Display: "GitLab", Kind: ServiceApp, Ports: []int{80, 443}, Public: []int{22}, Names: words("gitlab-workhorse"), Images: words("gitlab-ce gitlab-ee gitlab-jh")},
	{Slug: "gitea", Display: "Gitea", Kind: ServiceApp, Ports: []int{3000}, Public: []int{22, 2222}},
	{Slug: "forgejo", Display: "Forgejo", Kind: ServiceApp, Ports: []int{3000}, Public: []int{22, 2222}},
	{Slug: "gogs", Display: "Gogs", Kind: ServiceApp, Ports: []int{3000}, Public: []int{22, 2222}},
	{Slug: "home-assistant", Display: "Home Assistant", Kind: ServiceApp, Shell: true, Ports: []int{8123}, Names: words("hass homeassistant"), Images: words("homeassistant"), Runtime: "python"},
	{Slug: "alist", Display: "AList", Kind: ServiceApp, Ports: []int{5244, 5245}},
	{Slug: "openlist", Display: "OpenList", Kind: ServiceApp, Ports: []int{5244, 5245}},
	{Slug: "uptime-kuma", Display: "Uptime Kuma", Kind: ServiceApp, Ports: []int{3001}, Runtime: "node"},
	{Slug: "adguardhome", Display: "AdGuard Home", Kind: ServiceApp, Ports: []int{53, 853, 3000}, UDP: []int{53, 853}},
	{Slug: "pihole", Display: "Pi-hole", Kind: ServiceApp, Ports: []int{53, 80}, UDP: []int{53}, Names: words("pihole-ftl")},
	{Slug: "rpcbind", Display: "rpcbind", Kind: ServiceApp, Login: LoginNone, Ports: []int{111}, UDP: []int{111}},

	// AI services.
	{Slug: "litellm", Display: "LiteLLM", Kind: ServiceAdmin, Severity: RiskCritical, Ports: []int{4000}, Images: words("litellm-database litellm-non_root"), Runtime: "python",
		AI: true, Ecosystem: "PyPI", Package: "litellm", Hostnames: words("litellm llm-gateway llm-proxy")},
	{Slug: "open-webui", Display: "Open WebUI", Kind: ServiceAdmin, Severity: RiskCritical, Impact: ImpactServiceCompromise, Ports: []int{8080, 3000}, Runtime: "python",
		AI: true, Ecosystem: "PyPI", Package: "open-webui", Hostnames: words("open-webui openwebui")},
	{Slug: "mcp-inspector", Display: "MCP Inspector", Kind: ServiceControl, Shell: true, Severity: RiskCritical, Ports: []int{6274, 6277}, Images: words("modelcontextprotocol/inspector"), Runtime: "node",
		AI: true, Ecosystem: "npm", Package: "@modelcontextprotocol/inspector", Hostnames: words("mcp-inspector")},
	{Slug: "ollama", Display: "Ollama", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{11434},
		AI: true, Ecosystem: "Go", Package: "github.com/ollama/ollama", Hostnames: words("ollama")},
	{Slug: "vllm", Display: "vLLM", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{8000}, Images: words("vllm-openai"), Runtime: "python",
		AI: true, Ecosystem: "PyPI", Package: "vllm", Hostnames: words("vllm")},
	{Slug: "lm-studio", Display: "LM Studio", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{1234}, Names: []string{"lms", "lm studio", "llmster"},
		AI: true, Hostnames: words("lm-studio lmstudio")},
	{Slug: "llama-server", Display: "llama.cpp server", Kind: ServiceAdmin, Login: LoginOff, Severity: RiskHigh, Impact: ImpactServiceCompromise, Ports: []int{8080}, Images: words("llama.cpp"),
		AI: true, Hostnames: words("llama-server llamacpp")},

	// Known, and no finding of the rules that read this list.
	{Slug: "nginx", Display: "Nginx", Kind: ServiceWeb, Names: words("tengine")},
	{Slug: "openresty", Display: "OpenResty", Kind: ServiceWeb},
	{Slug: "apache", Display: "Apache", Kind: ServiceWeb, Names: words("apache2 httpd"), Images: words("httpd")},
	{Slug: "caddy", Display: "Caddy", Kind: ServiceWeb},
	{Slug: "traefik", Display: "Traefik", Kind: ServiceWeb, Names: words("coolify-proxy dokploy-traefik")},
	{Slug: "lighttpd", Display: "lighttpd", Kind: ServiceWeb},
	{Slug: "litespeed", Display: "LiteSpeed", Kind: ServiceWeb, Names: words("lshttpd openlitespeed lsws"), Images: words("openlitespeed")},
	{Slug: "tomcat", Display: "Tomcat", Kind: ServiceWeb, Names: words("org.apache.catalina."), Runtime: "java"},
	{Slug: "ssh", Display: "OpenSSH", Kind: ServiceSSH, Ports: []int{22}, Names: words("sshd openssh-server openssh dropbear")},
}

func words(s string) []string { return strings.Fields(s) }

// Listener is what an audit knows about the program behind a port.
type Listener struct {
	Process string // as the kernel names it, cut off after 15 characters
	Unit    string // systemd unit
	Exe     string // program file
	Program string // the script, archive or class a runtime such as Java runs
	Package string // package the program comes from
	Image   string // image of the container
	Proto   string
	Port    int // where the program itself listens: inside the container when the port is published
}

// FindService names the service behind a port. guess is true when nothing but the number of the port speaks for it.
func FindService(l Listener) (svc Service, guess, ok bool) {
	if svc, ok := ServiceForImage(l.Image); ok && (l.Port == 0 || len(svc.ImagePorts) == 0 || slices.Contains(svc.ImagePorts, l.Port)) {
		return svc, false, true
	}
	runtime := cmp.Or(runtimeOf(path.Base(l.Exe)), runtimeOf(l.Process))
	silent := FrontProcess(l.Process)
	if !silent {
		if svc, ok = ServiceNamed(l.Process); ok && svc.Kind != ServiceWeb {
			return svc, false, true
		}
		if ok {
			runtime = "php" // pages in PHP have the process of the web server
		} else if svc, ok = serviceOfProgram(l, runtime); ok {
			return svc, false, true
		}
	}
	for _, s := range Services {
		ports := s.Ports
		if l.Proto == "udp" {
			ports = s.UDP
		}
		if !slices.Contains(ports, l.Port) || slices.Contains(commonPorts, l.Port) {
			continue
		}
		// Databases have successors under other names that speak their protocol on their port.
		if silent || runtime != "" && s.Runtime == runtime || runtime == "" && s.Kind == ServiceDatabase {
			return s, true, true
		}
	}
	return svc, false, ok
}

// serviceOfProgram names the service of a process that does not carry its name, from what the process runs, where that
// lies, and the unit it belongs to.
func serviceOfProgram(l Listener, runtime string) (Service, bool) {
	var names []string
	if runtime != "" {
		names = []string{path.Base(l.Program)}
		for _, file := range []string{l.Program, l.Exe} {
			dirs := strings.Split(strings.Trim(path.Dir(file), "/"), "/")
			if dirs[0] == "home" {
				dirs = dirs[min(2, len(dirs)):] // the name of a user, not of a program
			}
			slices.Reverse(dirs)
			names = append(names, dirs...)
		}
	}
	for _, name := range names {
		if s, ok := ServiceNamed(name); ok && s.Runtime == runtime {
			return s, true
		}
	}
	unit, _, _ := strings.Cut(strings.TrimSuffix(l.Unit, ".service"), "@")
	if s, ok := ServiceNamed(unit); ok && (runtime == "" || s.Runtime == runtime) {
		// What runs programs for others has them in its unit too.
		if s.Kind != ServiceControl || runtime != "" && l.Program == "" {
			return s, true
		}
	}
	return ServiceNamed(l.Package)
}

// commonPorts are the ports in the list that too many other programs use for a guess.
var commonPorts = []int{
	53, 80, 81, 443, 853, 1234, 2017, 2053, 2095, 2222, 2345, 3000, 3001, 3100, 4000, 4040, 4442, 4443, 4444, 5000, 5001,
	5050, 5555, 5700, 6000, 6001, 6767, 7000, 7001, 7500, 7800, 7860, 7878, 7890, 7891, 7893, 7897, 7900, 8000, 8001, 8080, 8081,
	8082, 8083, 8088, 8090, 8111, 8123, 8200, 8201, 8333, 8443, 8787, 8880, 8888, 8989, 9000, 9001, 9003, 9004, 9005, 9009,
	9090, 9091, 9093, 9094, 9097, 9117, 9120, 9180, 9600, 9696, 9876, 9997, 10000, 10001, 10080, 12345, 18080, 18888, 20000,
	50000, 54321,
}

// FrontProcess reports whether a process says nothing about the service behind its port: the name is unknown, or the
// process passes connections on to a container or to another machine.
func FrontProcess(process string) bool {
	switch process {
	case "", "-", "unknown", "systemd", "containerd-shim", "haproxy", "envoy", "socat", "stunnel", "stunnel4", "rinetd", "gost", "realm":
		return true
	}
	return ContainerProcess(process)
}

// ContainerProcess reports whether a process holds a port for a container.
func ContainerProcess(process string) bool {
	switch process {
	case "docker-proxy", "conmon", "netavark":
		return true
	}
	return RelayProcess(process)
}

// RelayProcess reports whether a process takes the connections to a container itself, for users of Docker and Podman who
// are not root. The packet filter treats it as a program of the host. The ports of root are forwarded in the kernel, and
// most rules for the host do not see them.
func RelayProcess(process string) bool {
	switch strings.TrimSuffix(process, ".avx2") {
	case "rootlesskit", "rootlessport", "slirp4netns", "pasta", "passt":
		return true
	}
	return false
}

// runtimeOf names the runtime a process belongs to. Newer versions of Node.js call their process MainThread.
func runtimeOf(process string) string {
	p := strings.ToLower(process)
	is := func(prefixes ...string) bool {
		return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(p, prefix) })
	}
	switch {
	case is("java"):
		return "java"
	case is("node", "npm", "npx", "bun", "deno", "mainthread"):
		return "node"
	case is("python", "uvicorn", "gunicorn", "hypercorn", "uwsgi"):
		return "python"
	case is("beam"):
		return "erlang"
	case is("php"):
		return "php"
	case is("perl"):
		return "perl"
	case is("ruby", "puma", "dotnet"):
		return "other"
	}
	return ""
}

// commLength is how much of its name the kernel keeps of a process.
const commLength = 15

type serviceIndex struct {
	names   map[string]*Service
	classes map[string]*Service // by the package of a Java class
	images  map[string]*Service
}

var indexServices = sync.OnceValue(func() serviceIndex {
	x := serviceIndex{names: map[string]*Service{}, classes: map[string]*Service{}, images: map[string]*Service{}}
	for i := range Services {
		s := &Services[i]
		for _, n := range append([]string{s.Slug}, s.Names...) {
			n = strings.ToLower(n)
			if strings.HasSuffix(n, ".") {
				x.classes[n] = s
				continue
			}
			x.names[n] = s
			if len(n) > commLength && x.names[n[:commLength]] == nil {
				x.names[n[:commLength]] = s
			}
		}
		for _, n := range append([]string{s.Slug}, s.Images...) {
			x.images[n] = s
		}
	}
	return x
})

var (
	reProgramFile = regexp.MustCompile(`\.(jar|war|js|mjs|cjs|py|pl|php)$`)
	reVersion     = regexp.MustCompile(`[-_]?v?[0-9]+([._-][0-9]+)*([.-](snapshot|release|final|alpine))?$`)
)

// ServiceNamed returns the service with a slug, or with a process, unit, package, archive or class of that name. A
// version at the end of the name does not count.
func ServiceNamed(name string) (Service, bool) {
	x := indexServices()
	n := reProgramFile.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "")
	for _, n := range []string{n, reVersion.ReplaceAllString(n, "")} {
		if s := x.names[n]; s != nil {
			return *s, true
		}
	}
	for prefix, s := range x.classes {
		if strings.HasPrefix(n, prefix) {
			return *s, true
		}
	}
	return Service{}, false
}

// ServiceInName returns the service that a part of a name speaks for, as in the names of machines and of Kubernetes
// services. The longest part that names one counts, and of two the last one: n8n-postgres is a database. The short names
// of some processes do not count, since they have other meanings: lms is a learning platform too.
func ServiceInName(name string) (Service, bool) {
	parts := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for n := min(len(parts), 4); n > 0; n-- {
		for i := len(parts) - n; i >= 0; i-- {
			part := strings.Join(parts[i:i+n], "-")
			if s, ok := ServiceNamed(part); ok && (len(part) > 4 || strings.HasPrefix(part, s.Slug)) {
				return s, true
			}
		}
	}
	return Service{}, false
}

// ServiceForImage returns the service a container image runs. Registry and account do not count: mirrors and copies
// of an image keep its name.
func ServiceForImage(image string) (Service, bool) {
	repo := ImageRepository(image)
	if repo == "" {
		return Service{}, false
	}
	x := indexServices()
	parts := strings.Split(repo, "/")
	last := parts[len(parts)-1]
	for _, n := range []string{strings.Join(parts[max(0, len(parts)-2):], "/"), last, reVersion.ReplaceAllString(last, "")} {
		if s := x.images[n]; s != nil {
			return *s, true
		}
	}
	return Service{}, false
}

// ImageVersion returns the tag of a container image, or "latest", which stands for a missing one.
func ImageVersion(image string) string { return cmp.Or(imageTag(image), "latest") }

// ForOwner reports whether a port of the service is for those who run it, so that strangers have no business there.
// outside is the number under which strangers reach the port, which differs from port when it is published.
func (s Service) ForOwner(proto string, port, outside int) bool {
	switch {
	case s.Kind == ServiceWeb || s.Kind == ServiceSSH || slices.Contains(s.Public, port):
		return false
	case proto == "udp":
		return slices.Contains(s.UDP, port)
	case s.OnlyPorts && !slices.Contains(s.Ports, port):
		return false
	case s.Kind == ServiceApp || slices.Contains(s.ImagePorts, 80):
		return outside != 80 && outside != 443
	}
	return true
}

// AsksLogin reports whether the service asks for a login unless somebody changed that. version is "" when unknown, and
// "latest" for an image that names none.
func (s Service) AsksLogin(version string) bool {
	if s.LoginSince == 0 || version == "latest" {
		return s.Login == LoginOn || s.LoginSince > 0
	}
	major, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= s.LoginSince
}

var reMajorVersion = regexp.MustCompile(`^v?\d+(\.|$)`)

// LoginShows reports whether AsksLogin is right for a container without LoginSettings, OpenSettings and settings of
// another kind: the table has the ways to turn the login on, and the version is known where it matters.
func (s Service) LoginShows(version string) bool {
	return s.Login == LoginOff && (s.Kind == ServiceDatabase || s.Kind == ServiceStore) && len(s.LoginSettings) > 0 && !s.LoginInData &&
		(s.LoginSince == 0 || reMajorVersion.MatchString(version))
}

// LoginFrom reads from the options and environment variables of a container whether the service asks for a login.
// Each is a name, or a name with its value. known is false when none of them says so.
func (s Service) LoginFrom(settings []string) (asks, known bool) {
	set := func(want string) bool {
		name, value, exact := strings.Cut(want, "=")
		named := false
		for _, have := range settings {
			n, v, valued := strings.Cut(have, "=")
			switch {
			case n != name:
			case !valued:
				named = true
			case exact:
				return strings.EqualFold(v, value)
			default:
				return !slices.Contains([]string{"", "0", "no", "false"}, strings.ToLower(v))
			}
		}
		return named && !exact
	}
	if slices.ContainsFunc(s.LoginSettings, set) {
		return true, true
	}
	return false, slices.ContainsFunc(s.OpenSettings, set)
}

// Risk is how bad it is that the internet reaches the service. asks says whether the service asks for a login, known
// whether the audit saw that or it is only what the service does unless somebody changes it.
func (s Service) Risk(asks, known bool) RiskLevel {
	switch {
	case s.Kind == ServiceMonitoring || s.Kind == ServiceApp:
		return cmp.Or(s.Severity, RiskMedium)
	case known && !asks:
		return RiskCritical
	case s.Severity != "":
		return s.Severity
	case asks:
		return RiskHigh
	}
	return RiskCritical
}

// EffectiveImpact is what a stranger who gets into the service gets hold of.
func (s Service) EffectiveImpact() ImpactLevel {
	switch {
	case s.Impact != "":
		return s.Impact
	case s.Kind == ServiceControl || s.Kind == ServiceDesktop:
		return ImpactRootOrEscape
	case s.Kind == ServiceApp:
		return ImpactServiceCompromise
	}
	return ImpactDataExposure
}

// SocketBehindNAT is set to true in the Data of a host.socket fact when the internet reaches the private address the
// socket is bound to under a public one, as on cloud servers.
const SocketBehindNAT = "behind_nat"

// SocketAddress returns the address a host.socket fact is bound to as strangers see it: every address of the host when
// the provider translates the public one to it.
func SocketAddress(data map[string]any) string {
	if nat, _ := data[SocketBehindNAT].(bool); nat {
		return "0.0.0.0"
	}
	address, _ := data["bind_address"].(string)
	return strings.TrimSpace(address)
}
