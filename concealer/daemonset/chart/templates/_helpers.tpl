{{- define "concealer.settings" -}}
{{- $settings := dict "boot" .Values.boot "trustee" .Values.keyBroker.trustee "registry" .Values.registry "tls" .Values.tls "vm" .Values.vm "network" .Values.network "proxy" .Values.proxy "worker" .Values.worker "startup" (pick .Values.startup "scratchTimeoutSeconds") -}}
{{- $provider := keys .Values.workerAuthority | first -}}
{{- if eq $provider "trustee" -}}
  {{- $_ := set $settings "trusteeAuthority" .Values.workerAuthority.trustee -}}
{{- else -}}
  {{- /* The launcher uses the same Transit and PKI client configuration for Vault and OpenBao. */ -}}
  {{- $_ := set $settings "vault" (index .Values.workerAuthority $provider) -}}
{{- end -}}
{{- with .Values.tee.snp -}}
  {{- $_ := set $settings "snp" (pick . "cbitpos" "reducedPhysBits") -}}
{{- end -}}
{{- $settings | mustToJson -}}
{{- end -}}

{{- define "concealer.configName" -}}
{{- printf "%s-config-%s" .Release.Name (include "concealer.settings" . | sha256sum | trunc 16) -}}
{{- end -}}
