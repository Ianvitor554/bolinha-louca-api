export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>
}

export interface Env {
  SUPABASE_URL?: string
  SUPABASE_PUBLISHABLE_KEY?: string
  SUPABASE_SECRET_KEY?: string
  ALLOWED_ORIGINS?: string
  GOOGLE_PLAY_SERVICE_ACCOUNT_JSON?: string
  REWARD_SIGNING_SECRET?: string
  SKIN_ELIGIBILITY_SECRET?: string
  OPS_TOKEN?: string
  PUBLIC_RATE_LIMIT?: RateLimit
  AUTH_RATE_LIMIT?: RateLimit
  USER_RATE_LIMIT?: RateLimit
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string) {
    super(code)
    this.status = status
    this.code = code
  }
}
