import { defineStore } from "pinia";

import { getUserInfo, login } from "../api/netprobe";

const TOKEN_STORAGE_KEY = "netprobe_token";
const AUTH_STORAGE_VERSION_KEY = "netprobe_auth_storage_version";
const AUTH_STORAGE_VERSION = "20260419-1";

interface UserInfo {
  id: number;
  username: string;
  name: string;
  permissions: string[];
}

export function bootstrapAuthStorage() {
  const currentVersion = localStorage.getItem(AUTH_STORAGE_VERSION_KEY);
  if (currentVersion === AUTH_STORAGE_VERSION) {
    return;
  }
  localStorage.removeItem(TOKEN_STORAGE_KEY);
  localStorage.setItem(AUTH_STORAGE_VERSION_KEY, AUTH_STORAGE_VERSION);
}

export const useAuthStore = defineStore("auth", {
  state: () => ({
    token: localStorage.getItem(TOKEN_STORAGE_KEY) || "",
    user: null as UserInfo | null,
    loading: false
  }),
  getters: {
    isAuthenticated(state) {
      return Boolean(state.token);
    }
  },
  actions: {
    setToken(token: string) {
      this.token = token;
      localStorage.setItem(TOKEN_STORAGE_KEY, token);
    },
    clearAuth() {
      this.token = "";
      this.user = null;
      localStorage.removeItem(TOKEN_STORAGE_KEY);
    },
    async fetchUserInfo() {
      if (!this.token) {
        return null;
      }
      try {
        this.user = await getUserInfo();
        return this.user;
      } catch (error) {
        this.clearAuth();
        throw error;
      }
    },
    async login(username: string, password: string) {
      this.loading = true;
      try {
        const data = await login({ username, password });
        this.setToken(data.token);
        await this.fetchUserInfo();
      } catch (error) {
        this.clearAuth();
        throw error;
      } finally {
        this.loading = false;
      }
    }
  }
});
