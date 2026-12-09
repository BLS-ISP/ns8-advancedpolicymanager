<template>
  <cv-grid fullWidth>
    <cv-row>
      <cv-column class="page-toolbar">
        <h2>{{ $t("status.title") }}</h2>
        <NsButton
          v-if="config.app_url"
          kind="primary"
          @click="openPolicyWebApp"
        >
          <span class="launch-btn-content">
            <span>{{ $t("status.open_webapp") }}</span>
            <Launch20 />
          </span>
        </NsButton>
      </cv-column>
    </cv-row>

    <cv-row v-if="error.getStatus" class="mg-bottom-md">
      <cv-column>
        <NsInlineNotification
          kind="error"
          :title="$t('action.get-status')"
          :description="error.getStatus"
          :showCloseButton="false"
        />
      </cv-column>
    </cv-row>

    <cv-row v-if="error.listBackupRepositories" class="mg-bottom-md">
      <cv-column>
        <NsInlineNotification
          kind="error"
          :title="$t('action.list-backup-repositories')"
          :description="error.listBackupRepositories"
          :showCloseButton="false"
        />
      </cv-column>
    </cv-row>

    <cv-row v-if="error.listBackups" class="mg-bottom-md">
      <cv-column>
        <NsInlineNotification
          kind="error"
          :title="$t('action.list-backups')"
          :description="error.listBackups"
          :showCloseButton="false"
        />
      </cv-column>
    </cv-row>

    <cv-row v-if="!loading.getConfiguration && !config.host" class="mg-bottom-md">
      <cv-column>
        <NsInlineNotification
          kind="warning"
          :title="$t('common.not_configured')"
          :description="$t('status.not_configured_yet')"
          :actionLabel="$t('status.go_to_settings')"
          @action="goToSettings"
          :showCloseButton="false"
        />
      </cv-column>
    </cv-row>

    <!-- Overview Cards -->
    <div class="card-grid">
      <NsInfoCard
        light
        :title="instanceLabel || instanceName || $t('status.app_instance')"
        :description="$t('status.app_instance')"
        :icon="Application32"
        :loading="loading.getConfiguration"
      >
        <template slot="content">
          <div class="kv-list">
            <div class="kv-row">
              <span class="kv-label">{{ $t("status.webapp_url") }}</span>
              <span class="kv-value">
                <cv-link
                  v-if="config.app_url"
                  :href="config.app_url"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <span class="launch-btn-content">
                    <span>{{ config.app_url }}</span>
                    <Launch20 />
                  </span>
                </cv-link>
                <span v-else>{{ $t("common.not_configured") }}</span>
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">{{ $t("settings.http2https") }}</span>
              <span class="kv-value">
                {{ config.http2https ? $t("common.enabled") : $t("common.disabled") }}
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">{{ $t("settings.lets_encrypt") }}</span>
              <span class="kv-value">
                {{ config.lets_encrypt ? $t("common.enabled") : $t("common.disabled") }}
              </span>
            </div>
          </div>
        </template>
      </NsInfoCard>

      <NsInfoCard
        light
        :title="$t('status.directory_binding')"
        :description="$t('status.bound_user_domain')"
        :icon="Events32"
        :loading="loading.getConfiguration"
      >
        <template slot="content">
          <div class="kv-list">
            <div class="kv-row">
              <span class="kv-label">{{ $t("status.bound_user_domain") }}</span>
              <span class="kv-value">
                <cv-tag
                  v-if="config.ldap_domain"
                  kind="blue"
                  :label="config.ldap_domain"
                />
                <cv-tag
                  v-else
                  kind="gray"
                  :label="$t('status.unbound_domain')"
                />
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">{{ $t("status.admin_groups") }}</span>
              <span class="kv-value">{{ config.admin_groups || "-" }}</span>
            </div>
            <div class="kv-row">
              <span class="kv-label">{{ $t("status.bootstrap_admin") }}</span>
              <span class="kv-value">
                <span v-if="config.bootstrap_admin_enabled">
                  {{ $t("common.enabled") }} ({{ config.bootstrap_admin_username }})
                </span>
                <span v-else>{{ $t("common.disabled") }}</span>
              </span>
            </div>
          </div>
        </template>
      </NsInfoCard>

      <NsInfoCard
        light
        :title="installationNodeTitle"
        :titleTooltip="installationNodeTitleTooltip"
        :description="$t('status.installation_node')"
        :icon="EdgeNode32"
        :loading="loading.getStatus"
      />

      <NsBackupCard
        :title="coreT('backup.title', $t('status.backup'))"
        :noBackupMessage="
          coreT('backup.no_backup_configured', $t('status.no_backup_configured'))
        "
        :goToBackupLabel="
          coreT('backup.go_to_backup', $t('status.go_to_backup'))
        "
        :repositoryLabel="
          coreT('backup.repository', $t('status.backup_repository'))
        "
        :statusLabel="coreT('common.status', $t('status.title'))"
        :statusSuccessLabel="coreT('common.success', $t('status.backup_success'))"
        :statusNotRunLabel="
          coreT('backup.backup_has_not_run_yet', $t('status.backup_not_run'))
        "
        :statusErrorLabel="coreT('error.error', $t('status.backup_error'))"
        :completedLabel="coreT('backup.completed', $t('status.backup_completed'))"
        :durationLabel="coreT('backup.duration', $t('status.backup_duration'))"
        :totalSizeLabel="
          coreT('backup.total_size', $t('status.backup_total_size'))
        "
        :totalFileCountLabel="
          coreT('backup.total_file_count', $t('status.backup_total_file_count'))
        "
        :backupDisabledLabel="coreT('common.disabled', $t('common.disabled'))"
        :showMoreLabel="coreT('common.show_more', $t('status.show_more'))"
        :multipleUncertainStatusLabel="
          coreT(
            'backup.some_backups_failed_or_are_pending',
            $t('status.backup_uncertain')
          )
        "
        :moduleId="instanceName"
        :moduleUiName="instanceLabel"
        :repositories="backupRepositories"
        :backups="backups"
        :loading="loading.listBackupRepositories || loading.listBackups"
        :coreContext="core || {}"
        light
      />

      <NsSystemLogsCard
        :title="coreT('system_logs.card_title', $t('status.system_logs'))"
        :description="
          coreT(
            'system_logs.card_description',
            $t('status.system_logs_description', {
              name: instanceLabel || instanceName,
            }),
            {
              name: instanceLabel || instanceName,
            }
          )
        "
        :buttonLabel="
          coreT('system_logs.card_button_label', $t('status.go_to_system_logs'))
        "
        :router="core ? core.$router : null"
        context="module"
        :moduleId="instanceName"
        light
      />
    </div>

    <!-- Systemd Services -->
    <cv-row class="mg-bottom-md">
      <cv-column>
        <h4 class="mg-bottom-md">{{ $t("status.services") }}</h4>
        <div v-if="status.services && status.services.length" class="card-grid">
          <NsSystemdServiceCard
            v-for="service in status.services"
            :key="service.name"
            light
            :serviceName="service.name"
            :active="service.active"
            :failed="service.failed"
            :enabled="service.enabled"
            :activeLabel="$t('status.active')"
            :inactiveLabel="$t('status.inactive')"
            :enabledLabel="$t('status.enabled')"
            :disaledLabel="$t('status.disabled')"
            :failedLabel="$t('status.failed')"
            :icon="Cube32"
          />
        </div>
        <cv-tile v-else kind="standard" :light="true">
          {{ $t("status.no_services") }}
        </cv-tile>
      </cv-column>
    </cv-row>

    <!-- Container Images & Volumes -->
    <div class="card-grid">
      <cv-tile kind="standard" :light="true">
        <h4 class="mg-bottom-md">{{ $t("status.app_images") }}</h4>
        <cv-structured-list v-if="status.images && status.images.length">
          <template slot="headings">
            <cv-structured-list-heading>{{ $t("status.name") }}</cv-structured-list-heading>
            <cv-structured-list-heading>{{ $t("status.size") }}</cv-structured-list-heading>
            <cv-structured-list-heading>{{ $t("status.created") }}</cv-structured-list-heading>
          </template>
          <template slot="items">
            <cv-structured-list-item
              v-for="img in status.images"
              :key="img.name"
            >
              <cv-structured-list-data>{{ img.name }}</cv-structured-list-data>
              <cv-structured-list-data>{{ img.size | byteFormat }}</cv-structured-list-data>
              <cv-structured-list-data>{{ img.created || "-" }}</cv-structured-list-data>
            </cv-structured-list-item>
          </template>
        </cv-structured-list>
        <div v-else>{{ $t("status.no_images") }}</div>
      </cv-tile>

      <cv-tile kind="standard" :light="true">
        <h4 class="mg-bottom-md">{{ $t("status.app_volumes") }}</h4>
        <cv-structured-list v-if="status.volumes && status.volumes.length">
          <template slot="headings">
            <cv-structured-list-heading>{{ $t("status.name") }}</cv-structured-list-heading>
            <cv-structured-list-heading>{{ $t("status.mount") }}</cv-structured-list-heading>
          </template>
          <template slot="items">
            <cv-structured-list-item
              v-for="vol in status.volumes"
              :key="vol.name"
            >
              <cv-structured-list-data>{{ vol.name }}</cv-structured-list-data>
              <cv-structured-list-data>{{ vol.mount || "-" }}</cv-structured-list-data>
            </cv-structured-list-item>
          </template>
        </cv-structured-list>
        <div v-else>{{ $t("status.no_volumes") }}</div>
      </cv-tile>
    </div>
  </cv-grid>
</template>

<script>
import Launch20 from "@carbon/icons-vue/es/launch/20";
import Application32 from "@carbon/icons-vue/es/application/32";
import Events32 from "@carbon/icons-vue/es/events/32";
import EdgeNode32 from "@carbon/icons-vue/es/edge-node/32";
import Cube32 from "@carbon/icons-vue/es/cube/32";
import {
  PageTitleService,
  QueryParamService,
  TaskService,
  UtilService,
} from "@nethserver/ns8-ui-lib";
import { mapState } from "vuex";
import to from "../utils/to";

export default {
  name: "Status",
  components: {
    Launch20,
  },
  mixins: [TaskService, UtilService, QueryParamService, PageTitleService],
  pageTitle() {
    return this.$t("status.title") + " - Advanced Policy Manager";
  },
  data() {
    return {
      q: {
        page: "status",
      },
      urlCheckInterval: null,
      Application32,
      Events32,
      EdgeNode32,
      Cube32,
      config: {
        host: "",
        http2https: true,
        lets_encrypt: false,
        ldap_domain: "",
        admin_groups: "Domain Admins,admins",
        bootstrap_admin_enabled: true,
        bootstrap_admin_username: "admin",
        app_url: "",
      },
      status: {
        instance: "",
        node: null,
        node_ui_name: "",
        services: [],
        images: [],
        volumes: [],
      },
      backupRepositories: [],
      backups: [],
      loading: {
        getStatus: false,
        getConfiguration: false,
        listBackupRepositories: false,
        listBackups: false,
      },
      error: {
        getStatus: "",
        listBackupRepositories: "",
        listBackups: "",
      },
    };
  },
  computed: {
    ...mapState(["instanceName", "instanceLabel", "core"]),
    installationNodeTitle() {
      if (this.status && this.status.node) {
        if (this.status.node_ui_name) {
          return this.status.node_ui_name;
        }
        return this.$t("status.node", { node: this.status.node });
      }
      return this.$t("status.installation_node");
    },
    installationNodeTitleTooltip() {
      if (this.status && this.status.node && this.status.node_ui_name) {
        return this.$t("status.node", { node: this.status.node });
      }
      return "";
    },
  },
  beforeRouteEnter(toRoute, fromRoute, next) {
    next((vm) => {
      try {
        if (
          window.parent &&
          window.parent.core &&
          window.parent.core.$route &&
          window.parent.core.$router
        ) {
          vm.watchQueryData(vm);
          vm.urlCheckInterval = vm.initUrlBindingForApp(vm, vm.q.page);
        }
      } catch (_) {
        // Standalone preview without NS8 parent frame
      }
    });
  },
  beforeRouteLeave(toRoute, fromRoute, next) {
    if (this.urlCheckInterval) {
      clearInterval(this.urlCheckInterval);
      this.urlCheckInterval = null;
    }
    next();
  },
  beforeDestroy() {
    if (this.urlCheckInterval) {
      clearInterval(this.urlCheckInterval);
      this.urlCheckInterval = null;
    }
  },
  watch: {
    instanceName: {
      immediate: true,
      handler(val) {
        if (val && this.core && this.core.$root) {
          this.getStatus();
          this.getConfiguration();
          this.listBackupRepositories();
        }
      },
    },
  },
  methods: {
    coreT(key, fallback, params) {
      if (this.core && typeof this.core.$t === "function") {
        return params ? this.core.$t(key, params) : this.core.$t(key);
      }
      return fallback;
    },
    openPolicyWebApp() {
      if (this.config.app_url) {
        window.open(this.config.app_url, "_blank", "noopener,noreferrer");
      }
    },
    goToSettings() {
      if (this.core && this.core.$router && this.instanceName) {
        this.goToAppPage(this.instanceName, "settings");
      } else if (this.$route.path !== "/settings") {
        this.$router.push("/settings").catch(() => {});
      }
    },
    async getStatus() {
      if (!this.core || !this.core.$root) {
        return;
      }
      this.loading.getStatus = true;
      this.error.getStatus = "";
      const taskAction = "get-status";
      const eventId = this.getUuid();

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.getStatusAborted
      );
      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.getStatusCompleted
      );

      const [err] = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );

      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.getStatus = this.getErrorMessage(err);
        this.loading.getStatus = false;
      }
    },
    getStatusAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.error.getStatus = this.$t("error.generic_error");
      this.loading.getStatus = false;
    },
    getStatusCompleted(taskContext, taskResult) {
      if (taskResult && taskResult.output) {
        this.status = taskResult.output;
      }
      this.loading.getStatus = false;
    },
    async getConfiguration() {
      if (!this.core || !this.core.$root) {
        return;
      }
      this.loading.getConfiguration = true;
      const taskAction = "get-configuration";
      const eventId = this.getUuid();

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.getConfigurationAborted
      );
      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.getConfigurationCompleted
      );

      const [err] = await to(
        this.createModuleTaskForApp(this.instanceName, {
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );

      if (err) {
        this.loading.getConfiguration = false;
        this.createErrorNotificationForApp(
          err,
          this.$t("task.cannot_create_task", { action: taskAction })
        );
      }
    },
    getConfigurationAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.loading.getConfiguration = false;
    },
    getConfigurationCompleted(taskContext, taskResult) {
      if (taskResult && taskResult.output) {
        this.config = {
          ...this.config,
          ...taskResult.output,
        };
      }
      this.loading.getConfiguration = false;
    },
    async listBackupRepositories() {
      if (!this.core || !this.core.$root) {
        return;
      }
      this.loading.listBackupRepositories = true;
      this.error.listBackupRepositories = "";
      const taskAction = "list-backup-repositories";
      const eventId = this.getUuid();

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.listBackupRepositoriesAborted
      );
      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.listBackupRepositoriesCompleted
      );

      const [err] = await to(
        this.createClusterTaskForApp({
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );

      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.listBackupRepositories = this.getErrorMessage(err);
        this.loading.listBackupRepositories = false;
      }
    },
    listBackupRepositoriesAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.error.listBackupRepositories = this.$t("error.generic_error");
      this.loading.listBackupRepositories = false;
    },
    listBackupRepositoriesCompleted(taskContext, taskResult) {
      const repositories =
        taskResult &&
        taskResult.output &&
        Array.isArray(taskResult.output.repositories)
          ? [...taskResult.output.repositories].sort(
              this.sortByProperty("name")
            )
          : [];
      this.backupRepositories = repositories;
      this.loading.listBackupRepositories = false;
      this.listBackups();
    },
    async listBackups() {
      if (!this.core || !this.core.$root) {
        return;
      }
      this.loading.listBackups = true;
      this.error.listBackups = "";
      const taskAction = "list-backups";
      const eventId = this.getUuid();

      this.core.$root.$once(
        `${taskAction}-aborted-${eventId}`,
        this.listBackupsAborted
      );
      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.listBackupsCompleted
      );

      const [err] = await to(
        this.createClusterTaskForApp({
          action: taskAction,
          extra: {
            title: this.$t("action." + taskAction),
            isNotificationHidden: true,
            eventId,
          },
        })
      );

      if (err) {
        console.error(`error creating task ${taskAction}`, err);
        this.error.listBackups = this.getErrorMessage(err);
        this.loading.listBackups = false;
      }
    },
    listBackupsAborted(taskResult, taskContext) {
      console.error(`${taskContext.action} aborted`, taskResult);
      this.error.listBackups = this.$t("error.generic_error");
      this.loading.listBackups = false;
    },
    listBackupsCompleted(taskContext, taskResult) {
      const backups =
        taskResult &&
        taskResult.output &&
        Array.isArray(taskResult.output.backups)
          ? [...taskResult.output.backups].sort(this.sortByProperty("name"))
          : [];

      for (const backup of backups) {
        const repo = this.backupRepositories.find(
          (r) => r.id == backup.repository
        );
        if (repo) {
          backup.repoName = repo.name;
        }
      }
      this.backups = backups;
      this.loading.listBackups = false;
    },
  },
};
</script>
