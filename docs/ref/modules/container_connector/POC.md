# Wazuh Agent Spike — Kubernetes Container Monitoring

## Summary

### Issue #36095 — Kubernetes & Docker Connector (container_connector module)

The `container_connector` module runs as a background thread on every node and maintains a live cache of container and pod metadata. For Kubernetes, it authenticates against the API server using a hybrid credential resolution strategy: explicit values in the `<kubernetes>` config block take precedence, and the in-cluster service account defaults (`ca.crt`, bearer token, `KUBERNETES_SERVICE_HOST`) are used as fallback. The bearer token is re-read from disk on every API call so that projected token rotations (default TTL 1 hour in Kubernetes >= 1.21) are handled transparently without a restart. For Docker, the connector accesses the daemon via Unix socket (`/var/run/docker.sock`), calling `GET /containers/json` followed by a per-container inspect to collect name, image, state, labels, and network settings. Both backends share the same poll-based refresh loop (configurable interval, default 60 s, with exponential backoff up to 300 s on failure) and expose their metadata through a single Unix-socket IPC server. The poll model was chosen for its simplicity and resilience; the Kubernetes Watch API was fully analyzed as a future drop-in replacement that would reduce detection latency from up to 5 s to under 100 ms and eliminate missed ephemeral containers, at the cost of `resourceVersion` state management and a reconnect loop. The entire implementation uses only libraries already bundled with Wazuh — OpenSSL and the in-tree libcurl wrapper — with no new dependencies.

### Issue #36101 — Kubernetes Container Log Collection via logcollector

Container log collection is built on direct file-tailing of the kubelet log directory rather than streaming through the Kubernetes API. The agent reads log content from `/var/log/pods/<ns>_<pod>_<uid>/<container>/<N>.log` on disk and queries the Kubernetes API only for enrichment metadata (image, labels, namespace). This is the same architecture used by Fluent Bit, Filebeat, and Vector, and is the only approach that supports exact byte-offset resume: the agent checkpoints each container by inode, byte offset, and last CRI timestamp, and on restart seeks directly to the saved position if the file and inode still match. When they do not — because kubelet rotated the file while the agent was down — a four-tier recovery ladder locates the checkpointed inode among the plain-rotated siblings, drains forward through any newer rotated files, and falls back to a gap marker with a warning if the files have been garbage-collected. The metadata and tail loops are deliberately decoupled: the `container_connector` module owns the API poll and the metadata cache, while the logcollector `read_kubernetes` reader owns filesystem scanning, CRI parsing, enrichment over IPC, and checkpointing. An API outage does not stop collection — tracked containers continue to be drained from the cache, and new containers are picked up from path-derived metadata with labels backfilled when the API returns. The acceptance criterion of zero loss and zero duplicates across a full agent restart was proven on a kind cluster for graceful restart, pod recreation, and a restart spanning a log rotation.

---

## POC

### Prerequisites

- Docker and `kind` installed on the VM.
- `kubectl` installed and on `$PATH`.
- `envsubst` available (`gettext` package on Ubuntu/Debian).
- A Wazuh agent installed at `/var/ossec` on the same VM.
- The repo checked out; all paths below are relative to the repo root.

---

### Step 1 — Create the host log directories

The kind worker node bind-mounts these paths from the VM host so that kubelet's pod logs are visible to the Wazuh agent running on the VM. The directories must exist before the cluster is created.

```bash
sudo mkdir -p /var/log/pods /var/log/containers
sudo chmod 755 /var/log/pods /var/log/containers
```

---

### Step 2 — Create the kind cluster

The cluster is defined by `kind-config.yaml`. It creates one control-plane node and one worker node with kubelet log rotation tuned small (1 MiB per file, 3 files) to make rotation scenarios easy to trigger, and mounts `/var/log/pods` and `/var/log/containers` from the host into the worker.

`src/wazuh_modules/container_connector/qa/kind/kind-config.yaml`:
```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: wazuh-spike
nodes:
  - role: control-plane
  - role: worker
    kubeadmConfigPatches:
      - |
        kind: KubeletConfiguration
        containerLogMaxSize: "1Mi"
        containerLogMaxFiles: 3
        maxPods: 150
    extraMounts:
      - hostPath: /var/log/pods
        containerPath: /var/log/pods
      - hostPath: /var/log/containers
        containerPath: /var/log/containers
```

Run `cluster-up.sh` to create the cluster, apply the `loadtest` namespace, and create the RBAC resources the agent needs to list pods:

```bash
./src/wazuh_modules/container_connector/qa/kind/scripts/cluster-up.sh
```

The script is idempotent — safe to re-run. To also deploy the log generator immediately, add `--with-gen`:

```bash
./src/wazuh_modules/container_connector/qa/kind/scripts/cluster-up.sh --with-gen
```

Verify the cluster is healthy:

```bash
kubectl get nodes
# NAME                        STATUS   ROLES           AGE
# wazuh-spike-control-plane   Ready    control-plane   ...
# wazuh-spike-worker          Ready    <none>          ...
```

---

### Step 3 — Deploy log generators

The seqgen deployment runs N pods, each emitting sequenced lines at a fixed rate. This format is designed so `verify-sequences.py` can detect gaps and duplicates later.

Each line has the format:
```
SEQ <pod-name> <counter> <epoch.millis> [padding]
```

`src/wazuh_modules/container_connector/qa/kind/manifests/seqgen.yaml`:
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${SEQGEN_NAME}
  namespace: loadtest
spec:
  replicas: ${SEQGEN_REPLICAS}
  selector:
    matchLabels:
      app: ${SEQGEN_NAME}
  template:
    metadata:
      labels:
        app: ${SEQGEN_NAME}
        role: seqgen
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: gen
          image: python:3.12-alpine
          imagePullPolicy: IfNotPresent
          env:
            - name: POD_NAME
              valueFrom:
                fieldRef:
                  fieldPath: metadata.name
            - name: RATE
              value: "${SEQGEN_RATE}"
            - name: PAD
              value: "${SEQGEN_PAD}"
          command: ["python3", "-u", "-c"]
          args:
            - |
              import os, time
              rate = float(os.environ.get("RATE", "5"))
              pad = int(os.environ.get("PAD", "0"))
              pod = os.environ.get("POD_NAME", "unknown")
              padding = "x" * pad
              i = 0
              interval = 1.0 / rate
              next_t = time.monotonic()
              while True:
                  print(f"SEQ {pod} {i} {time.time():.3f} {padding}", flush=True)
                  i += 1
                  next_t += interval
                  delay = next_t - time.monotonic()
                  if delay > 0:
                      time.sleep(delay)
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
```

Deploy 3 pods at 5 lines/s (skip this if you used `--with-gen` above):

```bash
SEQGEN_NAME=seqgen SEQGEN_REPLICAS=3 SEQGEN_RATE=5 SEQGEN_PAD=0 \
  envsubst < src/wazuh_modules/container_connector/qa/kind/manifests/seqgen.yaml \
  | kubectl apply -f -

kubectl -n loadtest rollout status deploy/seqgen --timeout=120s
kubectl -n loadtest get pods -o wide
```

Verify logs are being written to the host:

```bash
ls /var/log/pods/loadtest_seqgen*/gen/
# 0.log
```

---

### Step 4 — Extract credentials

The agent needs a bearer token for the `wazuh-agent` service account (created by `cluster-up.sh` via the RBAC manifest) and the cluster CA certificate to verify the API server TLS certificate.

The token created here is short-lived (24 hours). Re-run this command and restart the agent before it expires.

```bash
# Bearer token
kubectl -n wazuh create token wazuh-agent --duration=24h \
  | sudo tee /var/ossec/etc/k8s-token > /dev/null

# CA certificate
kubectl config view --raw \
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d | sudo tee /var/ossec/etc/k8s-ca.crt > /dev/null

# Permissions
sudo chmod 640 /var/ossec/etc/k8s-ca.crt /var/ossec/etc/k8s-token
sudo chown root:wazuh /var/ossec/etc/k8s-ca.crt /var/ossec/etc/k8s-token
```

Get the values needed for the agent config:

```bash
# API server address
kubectl cluster-info | grep "control plane"
# Kubernetes control plane is running at https://127.0.0.1:43669

# Node name of the worker (must match exactly)
kubectl get nodes
# wazuh-spike-worker
```

---

### Step 5 — Configure the Wazuh agent

Add the following blocks to `/var/ossec/etc/ossec.conf`. Replace `<api_server>` and `<node_name>` with the values from the previous step.

```xml
<container_connector>
  <kubernetes>
    <enabled>yes</enabled>
    <api_server>https://127.0.0.1:43669</api_server>
    <ca_bundle>/var/ossec/etc/k8s-ca.crt</ca_bundle>
    <token_path>/var/ossec/etc/k8s-token</token_path>
    <node_name>wazuh-spike-worker</node_name>
    <poll_interval>5</poll_interval>
  </kubernetes>
</container_connector>

<localfile>
  <log_format>container</log_format>
  <location>kubernetes</location>
  <filter field="namespace">loadtest</filter>
</localfile>
```

The `<filter>` tag is optional. Remove it to collect logs from every namespace, or filter by other fields: `pod_name`, `container_name`, `image_name`, or `labels`.

Restart the agent to apply the configuration:

```bash
sudo /var/ossec/bin/wazuh-control restart
```

---

### Step 6 — Verify

**Agent logs** — the connector should enumerate the pods on the worker node and the logcollector should start tailing:

```bash
sudo tail -f /var/ossec/logs/ossec.log | grep -E "container-connector|kubernetes|localfile"
```

Expected output:

```
2026/06/24 12:59:49 wazuh-modulesd:container-connector: INFO: Starting Kubernetes connector. node_name='wazuh-spike-worker'.
2026/06/24 12:59:49 wazuh-modulesd:container-connector: INFO: PodWatcher started (polling every 5s; exponential backoff up to 300s on errors).
2026/06/24 12:59:49 wazuh-modulesd:container-connector: INFO: K8s client config resolved: api_server='https://127.0.0.1:43669', ca_bundle='/var/ossec/etc/k8s-ca.crt', token_path='/var/ossec/etc/k8s-token', node_name='wazuh-spike-worker'.
2026/06/24 12:59:49 wazuh-modulesd:container-connector: INFO: IpcServer listening on '/var/ossec/queue/sockets/container_connector'.
2026/06/24 12:59:49 wazuh-modulesd:container-connector: DEBUG: K8s pod: ns='loadtest' name='seqgen-567f64dd45-44w95' uid=28452810-... containers=1 owners=[ReplicaSet/seqgen-567f64dd45]
2026/06/24 12:59:49 wazuh-modulesd:container-connector: DEBUG:   container: name='gen' image='docker.io/library/python:3.12-alpine' id=3628321f9760 restarts=0 cgroup=32909
2026/06/24 12:59:49 wazuh-modulesd:container-connector: INFO: K8s snapshot synced: 5 pod(s), 5 container(s).
```

**Events in the Wazuh dashboard** — events arrive under the `wazuh-events-v5-unclassified` index with full Kubernetes enrichment in `event.original`:

```json
{
  "_index": ".ds-wazuh-events-v5-unclassified-000001",
  "_source": {
    "wazuh": {
      "protocol": { "queue": 49, "location": "gen" },
      "agent": {
        "id": "001",
        "name": "ubuntu-VirtualBox",
        "version": "v5.0.0"
      }
    },
    "event": {
      "original": "{\"collector\":\"logcollector\",\"module\":\"kubernetes\",\"data\":{\"log_line\":\"SEQ seqgen-567f64dd45-fjsp6 32534 1782322043.597 \",\"stream\":\"stdout\",\"timestamp\":\"2026-06-24T17:27:23.597375679Z\",\"kubernetes\":{\"namespace\":\"loadtest\",\"pod_name\":\"seqgen-567f64dd45-fjsp6\",\"pod_uid\":\"bd3ab5ef-9c6d-4fb4-b054-9e0386e113ea\",\"container_name\":\"gen\",\"container_id\":\"60ccadb430ee...\",\"image\":\"docker.io/library/python:3.12-alpine\"}}}"
    },
    "@timestamp": "2026-06-24T17:27:24.030Z"
  }
}
```

Each event carries the original log line plus the Kubernetes context resolved by the connector: namespace, pod name, pod UID, container name, container ID, and image.

---

### Teardown

```bash
kind delete cluster --name wazuh-spike
sudo rm -rf /var/log/pods /var/log/containers
```
