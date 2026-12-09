<template>
  <div class="app-side-menu-content">
    <div class="instance-name">
      <div v-if="instanceLabel">{{ instanceLabel }}</div>
      <div v-else-if="instanceName">{{ instanceName }}</div>
      <cv-skeleton-text v-else :heading="true" width="80%" />
    </div>

    <cv-side-nav-items>
      <cv-side-nav-link
        @click="navigateToPage('status')"
        :active="isLinkActive('status')"
      >
        <template v-slot:nav-icon>
          <Activity20 />
        </template>
        <span>{{ $t("status.title") }}</span>
      </cv-side-nav-link>

      <cv-side-nav-link
        @click="navigateToPage('settings')"
        :active="isLinkActive('settings')"
      >
        <template v-slot:nav-icon>
          <Settings20 />
        </template>
        <span>{{ $t("settings.title") }}</span>
      </cv-side-nav-link>

      <cv-side-nav-link
        @click="navigateToPage('about')"
        :active="isLinkActive('about')"
      >
        <template v-slot:nav-icon>
          <Information20 />
        </template>
        <span>{{ $t("about.title") }}</span>
      </cv-side-nav-link>
    </cv-side-nav-items>
  </div>
</template>

<script>
import Activity20 from "@carbon/icons-vue/es/activity/20";
import Settings20 from "@carbon/icons-vue/es/settings/20";
import Information20 from "@carbon/icons-vue/es/information/20";
import { QueryParamService, UtilService } from "@nethserver/ns8-ui-lib";
import { mapState } from "vuex";

export default {
  name: "AppSideMenuContent",
  components: {
    Activity20,
    Settings20,
    Information20,
  },
  mixins: [QueryParamService, UtilService],
  computed: {
    ...mapState(["instanceName", "instanceLabel", "core"]),
  },
  created() {
    this.$root.$on("appNavigation", this.onAppNavigation);
  },
  beforeDestroy() {
    this.$root.$off("appNavigation", this.onAppNavigation);
  },
  methods: {
    isLinkActive(page) {
      if (this.core) {
        try {
          return this.getPage() === page;
        } catch (_) {
          // fallback to router path
        }
      }
      return this.$route.path === `/${page}`;
    },
    onAppNavigation() {
      this.$forceUpdate();
    },
    navigateToPage(page) {
      if (this.core && this.core.$router && this.instanceName) {
        this.goToAppPage(this.instanceName, page);
        this.$nextTick(() => this.$forceUpdate());
      } else {
        const path = `/${page}`;
        if (this.$route.path !== path) {
          this.$router.push(path).catch(() => {});
        }
      }
      this.$emit("closeSideMenu");
    },
  },
};
</script>

<style scoped>
.instance-name {
  padding: 1rem 1rem 0.75rem;
  font-weight: 600;
  font-size: 0.95rem;
  border-bottom: 1px solid #e0e0e0;
  margin-bottom: 0.5rem;
}
</style>
