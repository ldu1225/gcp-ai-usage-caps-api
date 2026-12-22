"""Google-managed service agents: the exact Google-owned domains they live in.

A Google-managed service agent (P4SA) is created and used by a Google service, not by the customer. Denying one breaks
the Google feature behind it, so the caps engine never treats one as a policy subject.

Why exact domains and not the `gcp-sa-` prefix: project ids starting with `gcp-sa-` are NOT reserved (measured: a
normal organization user created one), so a prefix rule would let any customer service account named
`service-123456@gcp-sa-anything.iam.gserviceaccount.com` escape its limits. Project ids are globally unique, so an id
Google already uses cannot be taken by a customer; matching the whole domain is therefore safe whatever the local part
looks like (`service-N`, `service-org-N`, `bqcx-N-xxxx`, `pN-xxxx`, ...).

Sources: https://cloud.google.com/iam/docs/service-agents (page dated 2026-12-16) plus two domains seen in live IAM
policies that the page does not list (`cloud-ml.google.com`, `gcp-sa-dspm-hpsa`). An agent of a newer Google product is
not in this list: it stays unprotected and is reported with `google_agent_suspected: true` until it is registered with
PUT /v1/caps/protected-service-accounts/{email} or this list is updated.

Not in the list on purpose: `developer.gserviceaccount.com` (Compute Engine default) and `appspot.gserviceaccount.com`
(App Engine default). Those identities run customer workloads.
"""

from __future__ import annotations

import re

_SUFFIX = ".iam.gserviceaccount.com"

# <name> of gcp-sa-<name>.iam.gserviceaccount.com
_GCP_SA_PRODUCTS = """
    accessapproval adsdatahub agentgateway agentregistry aiplatform aiplatform-agx aiplatform-cc aiplatform-ft
    aiplatform-is aiplatform-pie aiplatform-re aiplatform-rl aiplatform-rlw aiplatform-vm alloydb analyticshub
    anthos anthosaudit anthosconfigmanagement anthosidentityservice anthospolicycontroller anthossupport
    apigateway apigateway-mgmt apigee apihub apikeys apim appdevexperience apphub appoptimize artifactregistry
    asm-hpsa assuredoss assuredworkloads audit-manager autoannotate backupdr backupdr-pr backupdr-run
    biglakeidentityfed biglakerestcatalog bigquery-condel bigquery-consp bigqueryconnection bigquerydatatransfer
    bigqueryri bigqueryspark bigquerytardis bigtable binaryauthorization bms bqms bundles businessaicode
    ccai-cmek ccaip ccinsights-cmek certificatemanager ces chronicle chronicle-org chronicle-soar cloud-cw
    cloud-cw-cmek cloud-ekg cloud-sql cloud-trace cloudaicompanion cloudasset cloudbatch cloudbuild
    cloudcontrolspartner clouddeploy cloudkms cloudresourcemanager cloudscheduler cloudtasks compute-usage
    config config-worker configdelivery connectedsheets connectors contactcenterinsights containerscanning
    containersec crashlytics csc-hpsa databasecenter dataconnectors dataform datafusion datalineage
    datamigration datapipelines dataplex dataplex-cmek dataprocenvbld dataprocrmnode datastream datastudio
    datastudio-cmek dbinsights dbmonitoring dep designcenter devconnect devicerun dialogflow dialogflow-cmek
    discoveryengine dns dspm-hpsa edgecontainer edgecontainercluster edgecontainergcr effectivepolicy ekms
    endpoints eventarc filer-backup firebase firebaseappcheck firebaseapphosting firebasedatabase
    firebasedataconnect firebaseml firebasemods firebasestorage firebasetelemetry firebasevertexai firestore
    firewallinsights fs-spanner ftp gcs-malware gdchardwaremanagement geminicloudassist geminicodeassistmp
    geminidataanalytics generativelanguage gkebackup gkedataplanev2 gkehub gkemulticloud gkemulticloudcontainer
    gkemulticloudcpmachine gkemulticloudnpmachine gkenode gkeonprem global-spanner gsuiteaddons healthcare
    hypercomputecluster iap identitytoolkit integrations ivs krmapihosting krmapihosting-dataplane ktd-control
    ktd-hpsa lakehouse livestream logging looker lustre managedflink managedkafka mcmetering mcsd memorystore
    meshconfig meshcontrolplane meshdataplane metastore mi migcenter modelarmor monitoring
    monitoring-notification multiclusteringress netapp networkactions networkconnectivity networkmanagement
    networksecurity notebooks notebooks-vm notebooksecurityscanner ns-authz nss-hpsa observability oci
    ondemandscanning osconfig osconfig-rollout othercloudcfg pam parallelstore playbooks pm privateca
    prod-bigqueryomni prod-dai-core progrollout pubsub pubsublite rbe recommendationengine remotebuild retail
    riskmanager rma routeoptim run-ai saasservicemgmt scc-bulk-export scc-notification scc-vmtd sccspanner
    secretmanager securewebproxy securitycenter servicedirectory servicemesh sourcemanager spanner spectrumsas
    speech storage-search storage-sra storageinsights tpu transcoder transferappliance translation v1-remediator
    vectorsearch vertex-agent vertex-agenv vertex-al vertex-bp vertex-custapp vertex-es vertex-eval vertex-ex
    vertex-ex-cc vertex-grounding vertex-logging vertex-memory vertex-mm vertex-moss-ft vertex-nb vertex-op
    vertex-rag vertex-sandbox vertex-session vertex-shtune vertex-skills vertex-telemetry vertex-tune vertex-vtc
    visionai vmmigration vmwareengine vpcaccess vs-cmek websecurityscanner workflows workloadmanager
    workstations workstationsvm
"""

# <project> of <project>.iam.gserviceaccount.com
_OTHER_IAM_PROJECTS = """
    bigquery-encryption cloud-filer cloud-memcache-sa cloud-ml cloud-ml.google.com cloud-redis cloud-tpu
    cloudcomposer-accounts compute-system container-analysis container-engine-robot containerregistry
    dataflow-service-producer-prod dataproc-accounts dlp-api firebase-rules gae-api-prod gcf-admin-robot
    gcp-gae-service gcp-ri-aiplatform gcp-ri-contactcenterinsights gcp-ri-identitypool gs-project-accounts
    remotebuildexecution security-center-api serverless-robot-prod service-consumer-management
    service-networking storage-transfer-service
"""

_FULL_DOMAINS = """
    cloudbuild.gserviceaccount.com cloudservices.gserviceaccount.com system.gserviceaccount.com
"""

GOOGLE_AGENT_DOMAINS = frozenset(
    ["gcp-sa-%s%s" % (name, _SUFFIX) for name in _GCP_SA_PRODUCTS.split()]
    + [name + _SUFFIX for name in _OTHER_IAM_PROJECTS.split()]
    + _FULL_DOMAINS.split())

_SUSPECT_RE = re.compile(r"(?:^service-(?:org-|folder-|project-)?[0-9]{6,}@)|(?:@gcp-(?:sa|ri)-)")


def is_google_agent(email) -> bool:
    """True when `email` (normalized, lower case) belongs to a Google-owned service agent domain."""
    return isinstance(email, str) and email.rpartition("@")[2] in GOOGLE_AGENT_DOMAINS


def looks_like_google_agent(email) -> bool:
    """True for a name shaped like a service agent in a domain this list does not know. A hint for operators only: a
    customer can create such a name, so it never protects anything."""
    return isinstance(email, str) and not is_google_agent(email) and _SUSPECT_RE.search(email) is not None
