/** 认证接口。 */

import { apiGet, apiPost, apiPut } from "@/api/client";

export interface LoginResponse {
  token: string;
  token_type: string;
  expires_in: number;
  expires_at: number;
  username: string | null;
}

export interface SessionResponse {
  authenticated: boolean;
  expires_at: number;
  username: string | null;
  user_id: number | null;
}

export interface BootstrapStatus {
  registration_required: boolean;
  legacy_login_available: boolean;
  registration_requires_bootstrap_password: boolean;
}

export interface AdminProfile {
  id: number;
  username: string;
  credential_version: number;
  last_login_at: string | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface AdminProfileUpdateResult {
  profile: AdminProfile;
  token: string;
  expires_at: number;
  message: string;
}

export function login(username: string | undefined, password: string): Promise<LoginResponse> {
  return apiPost<LoginResponse>("/auth/login", { username, password });
}

export function registerAdmin(
  username: string,
  password: string,
  bootstrapPassword?: string,
): Promise<LoginResponse> {
  return apiPost<LoginResponse>("/auth/register", {
    username,
    password,
    bootstrap_password: bootstrapPassword || undefined,
  });
}

export function fetchBootstrap(): Promise<BootstrapStatus> {
  return apiGet<BootstrapStatus>("/auth/bootstrap");
}

export function fetchSession(): Promise<SessionResponse> {
  return apiGet<SessionResponse>("/auth/session");
}

export function fetchProfile(): Promise<AdminProfile> {
  return apiGet<AdminProfile>("/auth/profile");
}

export function updateProfile(payload: {
  current_password: string;
  new_username?: string;
  new_password?: string;
}): Promise<AdminProfileUpdateResult> {
  return apiPut<AdminProfileUpdateResult>("/auth/profile", payload);
}
