import axios, { type AxiosInstance, type AxiosRequestConfig } from "axios";

type HttpClient = Omit<AxiosInstance, "get" | "post" | "patch" | "put" | "delete"> & {
  get<T = any>(url: string, config?: AxiosRequestConfig): Promise<T>;
  post<T = any>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T>;
  patch<T = any>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T>;
  put<T = any>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T>;
  delete<T = any>(url: string, config?: AxiosRequestConfig): Promise<T>;
};

const baseURL = import.meta.env.DEV ? "/" : (import.meta.env.VITE_API_BASE_URL || "/");

const rawClient = axios.create({
  baseURL,
  timeout: 15000
});

rawClient.interceptors.request.use((config) => {
  const token = localStorage.getItem("netprobe_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

rawClient.interceptors.response.use(
  (response) => {
    const payload = response.data;
    if (payload && typeof payload === "object" && "code" in payload && "data" in payload) {
      return payload.data;
    }
    return payload;
  },
  (error) => {
    const detail = error?.response?.data?.errors || error?.response?.data?.detail || error?.message || "请求失败";
    return Promise.reject(new Error(detail));
  }
);

const client = rawClient as HttpClient;

export default client;
