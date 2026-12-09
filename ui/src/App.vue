<template>
  <div id="ns8-app">
    <cv-content id="main-content" class="app-main-content">
      <AppSideMenuContent class="desktop-side-menu" />
      <AppMobileSideMenu />
      <div class="app-view-container">
        <router-view />
      </div>
    </cv-content>
  </div>
</template>

<script>
import AppSideMenuContent from "./components/AppSideMenuContent.vue";
import AppMobileSideMenu from "./components/AppMobileSideMenu.vue";
import {
  QueryParamService,
  TaskService,
  UtilService,
} from "@nethserver/ns8-ui-lib";
import { mapState, mapActions } from "vuex";
import to from "./utils/to";

const VALID_PAGES = ["status", "settings", "about"];

export default {
  name: "App",
  components: {
    AppSideMenuContent,
    AppMobileSideMenu,
  },
  mixins: [QueryParamService, TaskService, UtilService],
  computed: {
    ...mapState(["instanceName", "core"]),
  },
  created() {
    let core = null;
    try {
      core = window.parent && window.parent.core ? window.parent.core : null;
    } catch (_) {
      core = null;
    }
    this.setCoreInStore(core);

    let hashMatch = null;
    try {
      if (window.parent && window.parent.location) {
        hashMatch = /#\/apps\/([a-zA-Z0-9_-]+)/.exec(
          window.parent.location.hash
        );
      }
    } catch (_) {
      hashMatch = null;
    }
    const detectedInstance = hashMatch ? hashMatch[1] : "advancedpolicymanager1";
    this.setInstanceNameInStore(detectedInstance);

    // Listen to parent-frame route change events dispatched by QueryParamService
    window.addEventListener("changeRoute", this.onChangeRoute, false);

    if (core && core.$root) {
      core.$root.$on("changeLocale", this.onChangeLocale);
      core.$root.$on("toggleMobileSideMenu", this.onToggleMobileSideMenu);
      // Configure NS8 global keyboard shortcuts inside the app iframe
      core.$root.$emit("configureKeyboardShortcuts", window);
      this.listenToClusterEvents(core);
      this.retrieveInstalledModules();
    }

    // Honor deep links such as ?page=settings or ?page=about on initial load
    try {
      const queryParams = this.getQueryParamsForApp();
      const requestedPage = queryParams && queryParams.page;
      if (requestedPage && VALID_PAGES.includes(requestedPage)) {
        const targetPath = `/${requestedPage}`;
        if (this.$route.path !== targetPath) {
          this.$router.replace(targetPath).catch(() => {});
        }
      }
    } catch (_) {
      // Graceful fallback when running standalone without a parent frame
    }
  },
  beforeDestroy() {
    window.removeEventListener("changeRoute", this.onChangeRoute, false);
    if (this.core && this.core.$root) {
      this.core.$root.$off("changeLocale", this.onChangeLocale);
      this.core.$root.$off("toggleMobileSideMenu", this.onToggleMobileSideMenu);
      if (this.instanceName) {
        this.core.$root.$off(
          `${this.instanceName}-task-completed`,
          this.onModuleTaskCompleted
        );
      }
    }
  },
  methods: {
    ...mapActions([
      "setInstanceNameInStore",
      "setInstanceLabelInStore",
      "setCoreInStore",
      "setAppSideMenuShownInStore",
    ]),
    onChangeRoute(e) {
      const requestedPage = e && e.detail ? String(e.detail) : "status";
      const targetPage = VALID_PAGES.includes(requestedPage)
        ? requestedPage
        : "status";
      const targetPath = `/${targetPage}`;
      if (this.$route.path !== targetPath) {
        this.$router.replace(targetPath).catch(() => {});
      }
    },
    onChangeLocale(lang) {
      if (lang && this.$i18n) {
        this.$i18n.locale = lang;
      }
    },
    onToggleMobileSideMenu() {
      this.setAppSideMenuShownInStore(!this.$store.state.isAppSideMenuShown);
    },
    listenToClusterEvents(core) {
      core.$root.$on(
        `${this.instanceName}-task-completed`,
        this.onModuleTaskCompleted
      );
    },
    onModuleTaskCompleted() {
      this.retrieveInstalledModules();
    },
    async retrieveInstalledModules() {
      const taskAction = "list-installed-modules";
      const eventId = this.getUuid();

      if (!this.core || !this.core.$root) {
        return;
      }

      this.core.$root.$once(
        `${taskAction}-completed-${eventId}`,
        this.listInstalledModulesCompleted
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
        this.createErrorNotificationForApp(
          err,
          this.$t("task.cannot_create_task", { action: taskAction })
        );
      }
    },
    listInstalledModulesCompleted(taskContext, taskResult) {
      const modules = [];
      if (taskResult && taskResult.output) {
        for (const instanceList of Object.values(taskResult.output)) {
          if (Array.isArray(instanceList)) {
            modules.push(...instanceList);
          }
        }
      }
      const current = modules.find((m) => m.id === this.instanceName);
      if (current && current.ui_name) {
        this.setInstanceLabelInStore(current.ui_name);
      }
    },
  },
};
</script>

<style scoped>
.app-main-content {
  display: flex;
  min-height: 100vh;
  background: #f4f4f4;
  padding: 0;
}

.desktop-side-menu {
  width: 16rem;
  background: #ffffff;
  border-right: 1px solid #e0e0e0;
  flex-shrink: 0;
}

.app-view-container {
  flex: 1;
  padding: 2rem;
  max-width: 100%;
  overflow-x: hidden;
}

@media (max-width: 66rem) {
  .desktop-side-menu {
    display: none;
  }
  .app-view-container {
    padding: 1rem;
  }
}
</style>
