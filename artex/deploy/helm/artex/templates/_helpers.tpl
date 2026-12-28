{{/* Release-scoped base name for every object. 40 characters leave room for
     the suffixes and for the admission policy names. */}}
{{- define "artex.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Selector labels of one component: include "artex.selector" (list . "panel").
     They never change, so Deployment and StatefulSet selectors stay valid on upgrade. */}}
{{- define "artex.selector" -}}
{{- $root := index . 0 -}}
app.kubernetes.io/name: {{ $root.Chart.Name }}
app.kubernetes.io/instance: {{ $root.Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{/* All labels of one component: include "artex.labels" (list . "panel"). */}}
{{- define "artex.labels" -}}
{{- $root := index . 0 -}}
{{ include "artex.selector" . }}
{{- with $root.Values.images.tag }}
app.kubernetes.io/version: {{ . | quote }}
{{- end }}
app.kubernetes.io/part-of: artex
app.kubernetes.io/managed-by: {{ $root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" $root.Chart.Name $root.Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Image reference: include "artex.image" (list . .Values.images.runner). The
     tag comes from the image or from images.tag; a digest pins it instead. The
     runner images of 0.7.1 and older have no Kubernetes backend, so there is no
     default tag. */}}
{{- define "artex.image" -}}
{{- $root := index . 0 -}}
{{- $img := index . 1 -}}
{{- if $img.digest -}}
{{- printf "%s@%s" $img.repository $img.digest -}}
{{- else -}}
{{- $msg := printf "%s needs a tag: set images.tag to an ARTEX release with the Kubernetes sandbox backend (after 0.7.1), or a tag or digest for this image" $img.repository -}}
{{- printf "%s:%s" $img.repository (required $msg ($img.tag | default $root.Values.images.tag)) -}}
{{- end -}}
{{- end -}}

{{- define "artex.secretName" -}}
{{- required "existingSecret is required: create a Secret with POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN (see values.yaml) and set its name" .Values.existingSecret -}}
{{- end -}}

{{- define "artex.dataClaim" -}}
{{- .Values.persistence.data.existingClaim | default (printf "%s-data" (include "artex.fullname" .)) -}}
{{- end -}}

{{- define "artex.keysClaim" -}}
{{- .Values.persistence.keys.existingClaim | default (printf "%s-keys" (include "artex.fullname" .)) -}}
{{- end -}}

{{- define "artex.sandboxClaim" -}}
{{- .Values.persistence.sandbox.existingClaim | default (printf "%s-sandbox" (include "artex.fullname" .)) -}}
{{- end -}}

{{/* Non-empty when the sandbox volume is ReadWriteOnce: the panel, the runner
     and every task pod must then run on one node. */}}
{{- define "artex.pinToNode" -}}
{{- if eq .Values.persistence.sandbox.accessMode "ReadWriteOnce" -}}true{{- end -}}
{{- end -}}

{{/* ARTEX_KUBE_CLUSTER_CIDRS: sandbox.clusterCIDRs plus the API server addresses,
     which on managed clusters often lie outside the node range. Both are
     required (the schema also refuses them empty): without them the runner
     could reach any address on 443 and 6443, and the panel every private range.
     Both must be network addresses: the backend and the admission policies
     read 10.42.0.5/16 as 10.42.0.0/16, but the chart's NetworkPolicies carry
     it as written, which the API server refuses from Kubernetes 1.36
     (StrictIPCIDRValidation) and each CNI reads in its own way. */}}
{{- define "artex.clusterCIDRs" -}}
{{- $c := .Values.sandbox.clusterCIDRs -}}
{{- $a := .Values.networkPolicy.apiServerCIDRs -}}
{{- if not $c -}}
{{- fail "sandbox.clusterCIDRs is required: the cluster's pod, service and node CIDRs, which no task scope may open (see values.yaml for how to find them)" -}}
{{- end -}}
{{- if not $a -}}
{{- fail "networkPolicy.apiServerCIDRs is required: the kubernetes Service IP (kubectl get svc kubernetes -n default) and the API server endpoint addresses (kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes)" -}}
{{- end -}}
{{- range $name, $l := dict "sandbox.clusterCIDRs" $c "networkPolicy.apiServerCIDRs" $a -}}
{{- range $l -}}
{{- if include "artex.hostBits" . -}}
{{- fail (printf "%s: %s has bits set beyond its prefix length: list the network address (all host bits 0), or a single address as /32 or /128" $name .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- join "," (uniq (concat $c $a)) -}}
{{- end -}}

{{/* Non-empty when an IPv4 or IPv6 CIDR has bits set beyond its prefix length.
     The address as hex digits (8 or 32): those after the prefix must be 0,
     and the digit the prefix ends in must have its remaining bits 0. */}}
{{- define "artex.hostBits" -}}
{{- $p := splitList "/" . -}}
{{- $hex := "" -}}
{{- if contains ":" (index $p 0) -}}
{{- $h := splitList "::" (lower (index $p 0)) -}}
{{- $l := splitList ":" (index $h 0) -}}
{{- $r := list -}}
{{- if gt (len $h) 1 -}}{{- $r = splitList ":" (index $h 1) -}}{{- end -}}
{{- $z := list -}}
{{- range until (int (sub 8 (add (len $l) (len $r)))) -}}{{- $z = append $z "" -}}{{- end -}}
{{- range concat $l $z $r -}}{{- $hex = print $hex (trunc -4 (print "0000" .)) -}}{{- end -}}
{{- else -}}
{{- range splitList "." (index $p 0) -}}{{- $hex = printf "%s%02x" $hex (atoi .) -}}{{- end -}}
{{- end -}}
{{- $bits := atoi (index $p 1) -}}
{{- if not (regexMatch (printf "^.{%d}%s0*$" (div $bits 4) (index (list "" "[08]" "[048c]" "[02468ace]") (mod $bits 4))) $hex) -}}true{{- end -}}
{{- end -}}

{{/* 2 to the power n, as a string. */}}
{{- define "artex.pow2" -}}
{{- $r := 1 -}}{{- range until (int .) -}}{{- $r = mul $r 2 -}}{{- end -}}{{- $r -}}
{{- end -}}

{{/* An IPv4 CIDR as "<masked address as an integer>/<prefix length>". */}}
{{- define "artex.v4" -}}
{{- $p := splitList "/" . -}}
{{- $o := splitList "." (index $p 0) -}}
{{- $bits := atoi (index $p 1) -}}
{{- $a := add (mul (atoi (index $o 0)) 16777216) (mul (atoi (index $o 1)) 65536) (mul (atoi (index $o 2)) 256) (atoi (index $o 3)) -}}
{{- $s := atoi (include "artex.pow2" (sub 32 $bits)) -}}
{{- printf "%d/%d" (mul (div $a $s) $s) $bits -}}
{{- end -}}

{{/* NAT64 form of an IPv4 CIDR, as nat64Prefix in sandbox/kube.go: the masked
     address in the low 32 bits of 64:ff9b::/96 (RFC 6052), prefix length 96
     plus the IPv4 one, written as netip.Prefix.String writes it. */}}
{{- define "artex.nat64" -}}
{{- $v := splitList "/" (include "artex.v4" .) -}}
{{- $a := atoi (index $v 0) -}}
{{- $hi := div $a 65536 -}}
{{- $lo := mod $a 65536 -}}
{{- $bits := add 96 (atoi (index $v 1)) -}}
{{- if $hi -}}{{ printf "64:ff9b::%x:%x/%d" $hi $lo $bits }}
{{- else if $lo -}}{{ printf "64:ff9b::%x/%d" $lo $bits }}
{{- else -}}{{ printf "64:ff9b::/%d" $bits }}{{- end -}}
{{- end -}}

{{/* The address lists NewKubernetesBackend (sandbox/kube.go) builds, from the
     same values, as JSON. "denied": the egress proxy's internet rule excepts
     DefaultProxyDeniedCIDRs, then each IPv4 entry of kubeNeverCIDRs, the
     cluster CIDRs and sandbox.proxyDeniedCIDRs not inside an earlier one.
     "never" (ARTEX_NEVER_CIDRS): no task scope opens kubeNeverCIDRs, the
     cluster CIDRs and the NAT64 form of each denied range. The backend also
     adds the kubernetes Service IP when no cluster CIDR holds it: list it in
     networkPolicy.apiServerCIDRs. */}}
{{- define "artex.sandboxRanges" -}}
{{- /* Same order as sandbox/never.go: the fixed addresses, then the canonical cloud
     metadata endpoints and ranges (managementnet.MetadataEndpoints and
     MetadataPrefixes), then the overlay prefixes. The admission policy compares
     ARTEX_NEVER_CIDRS as one string, so a reorder on either side refuses every
     proxy pod. */ -}}
{{- $never := list "0.0.0.0/8" "127.0.0.0/8" "169.254.0.0/16" "::/128" "::1/128" "::ffff:0.0.0.0/96" "fe80::/10" "64:ff9b:1::/48" "2002::/24" "2002:7f00::/24" "2002:a9fe::/32" "2002:6464:64c8::/48" "100.100.100.200/32" "2002:a83f:8110::/48" "168.63.129.16/32" "2002:a9fe:a9fe::/48" "169.254.169.254/32" "fd00:ec2::254/128" "fd00:ec2::23/128" "fd20:ce::254/128" "2002:c000:c0::/48" "192.0.0.192/32" "fd00:c1::a9fe:a9fe/128" "fd00:42::42/128" "fd00:a9fe:a9fe::1/128" "fd00:100::100:200/128" "fd00:ec2::/32" -}}
{{- $never = concat $never (list "100.64.0.0/10" "fd7a:115c:a1e0::/48" "64:ff9b::6440:0/106" "2002:6440::/26") -}}
{{- $never = concat $never (splitList "," (include "artex.clusterCIDRs" .)) -}}
{{- $denied := list "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "100.100.100.200/32" "127.0.0.0/8" "168.63.129.16/32" "169.254.0.0/16" "172.16.0.0/12" "192.0.0.192/32" "192.168.0.0/16" "224.0.0.0/4" "240.0.0.0/4" -}}
{{- range $p := concat $never .Values.sandbox.proxyDeniedCIDRs -}}
{{- if not (contains ":" $p) -}}
{{- $pv := splitList "/" (include "artex.v4" $p) -}}
{{- $inside := false -}}
{{- range $denied -}}
{{- $dv := splitList "/" (include "artex.v4" .) -}}
{{- $s := atoi (include "artex.pow2" (sub 32 (atoi (index $dv 1)))) -}}
{{- if and (le (atoi (index $dv 1)) (atoi (index $pv 1))) (eq (div (atoi (index $pv 0)) $s) (div (atoi (index $dv 0)) $s)) -}}{{- $inside = true -}}{{- end -}}
{{- end -}}
{{- if not $inside -}}
{{- $a := atoi (index $pv 0) -}}
{{- $denied = append $denied (printf "%d.%d.%d.%d/%s" (div $a 16777216) (mod (div $a 65536) 256) (mod (div $a 256) 256) (mod $a 256) (index $pv 1)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $denied -}}{{- $never = append $never (include "artex.nat64" .) -}}{{- end -}}
{{- dict "never" $never "denied" $denied | toJson -}}
{{- end -}}

{{/* NetworkPolicy egress rule to the cluster DNS pods. */}}
{{- define "artex.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.sandbox.dns.namespace }}
      podSelector:
        matchLabels:
          {{- toYaml .Values.sandbox.dns.podLabels | nindent 10 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}

{{/* NetworkPolicy peers for every address except the cloud metadata endpoints
     and the cluster and API server CIDRs, and their NAT64 forms. No
     IPv4-mapped except under ::/0: the API server rejects it, and mapped
     addresses leave the pod as IPv4, where the first block applies. */}}
{{- define "artex.publicBlocks" -}}
{{- $v4 := list "169.254.0.0/16" "100.100.100.200/32" "168.63.129.16/32" "192.0.0.192/32" -}}
{{- $v6 := list "fe80::/10" "64:ff9b:1::/48" "2002::/24" "2002:7f00::/24" "2002:a9fe::/32" "2002:a83f:8110::/48" "2002:c000:c0::/48" "fd00:ec2::/32" "fd20:ce::254/128" "fd00:c1::a9fe:a9fe/128" "fd00:42::42/128" "fd00:a9fe:a9fe::1/128" "fd00:100::100:200/128" -}}
{{- range splitList "," (include "artex.clusterCIDRs" .) -}}
{{- if contains ":" . -}}{{- $v6 = append $v6 . -}}{{- else -}}{{- $v4 = append $v4 . -}}{{- end -}}
{{- end -}}
{{- range $v4 -}}{{- $v6 = append $v6 (include "artex.nat64" .) -}}{{- end -}}
- ipBlock:
    cidr: 0.0.0.0/0
    except: {{ toJson (uniq $v4) }}
- ipBlock:
    cidr: ::/0
    except: {{ toJson (uniq $v6) }}
{{- end -}}

{{/* NetworkPolicy peers of the weights download: public addresses only.
     artex.publicBlocks would not do: it leaves the panel every private range
     outside the cluster, where a model server or a database may live, and a
     download needs none. The IPv4 block excepts what the internet rule of a
     task's egress proxy excepts ("denied" of artex.sandboxRanges: the private,
     shared, loopback, link-local, metadata, multicast and reserved ranges, the
     cluster and API server CIDRs, sandbox.proxyDeniedCIDRs). The IPv6 block
     excepts loopback, link-local, the unique local addresses (fc00::/7, where
     the metadata endpoints are), the cluster's IPv6 CIDRs, the NAT64 form of
     each IPv4 range, and the whole local-use NAT64 prefix (64:ff9b:1::/48,
     RFC 8215): the chart cannot tell which of its addresses stand for a
     private one. */}}
{{- define "artex.jepaFetchBlocks" -}}
{{- $v4 := (include "artex.sandboxRanges" . | fromJson).denied -}}
{{- $v6 := list "::1/128" "fe80::/10" "fc00::/7" "64:ff9b:1::/48" -}}
{{- range splitList "," (include "artex.clusterCIDRs" .) -}}
{{- if contains ":" . -}}{{- $v6 = append $v6 . -}}{{- end -}}
{{- end -}}
{{- range $v4 -}}{{- $v6 = append $v6 (include "artex.nat64" .) -}}{{- end -}}
- ipBlock:
    cidr: 0.0.0.0/0
    except: {{ toJson $v4 }}
- ipBlock:
    cidr: ::/0
    except: {{ toJson (uniq $v6) }}
{{- end -}}

{{/* Non-empty when the world model sidecar is enabled with a checkpoint to
     download (jepa.weights). */}}
{{- define "artex.jepaWeights" -}}
{{- $w := .Values.jepa.weights -}}
{{- if and .Values.jepa.enabled (or $w.url $w.sha256) -}}
{{- if not (and $w.url $w.sha256) -}}
{{- fail "jepa.weights needs both url and sha256: a download is installed only when its SHA-256 matches" -}}
{{- end -}}
true
{{- end -}}
{{- end -}}

{{/* imagePullSecrets of the chart's own pods; task pods never get one. */}}
{{- define "artex.pullSecrets" -}}
{{- with .Values.images.pullSecrets -}}
imagePullSecrets:
{{- range . }}
  - name: {{ . }}
{{- end }}
{{- end -}}
{{- end -}}

{{/* A string map as a CEL literal. The schema keeps quotes out of the
     values. */}}
{{- define "artex.celMap" -}}
{{- $l := list -}}
{{- range $k, $v := . -}}{{- $l = append $l (printf "'%s': '%s'" $k $v) -}}{{- end -}}
{{ "{" }}{{ join ", " $l }}{{ "}" }}
{{- end -}}
