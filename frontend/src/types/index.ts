export interface NetworkInfo {
  chainIdHex: string;
  chainIdNum: number;
  name: string;
  shortName: string;
  symbol: string;
  explorerBase: string;
}

/** One RPC endpoint of the payment network (RPC_URL or RPC_URL_FALLBACK). Never carries a URL. */
export interface RpcEndpointStatus {
  configured: boolean;
  connected: boolean;
  /** Fallback only: false on a Sepolia server, where RPC_URL_FALLBACK is never used. */
  enabled?: boolean;
  issue?: string | null;
}

/** The server's single payment network, fixed by its deployment (production = Mainnet, staging = Sepolia). */
export interface RpcNetworkStatus {
  network: string;
  chain_id: number;
  configured: boolean;
  connected: boolean;
  checking?: boolean;
  primary: RpcEndpointStatus;
  fallback: RpcEndpointStatus;
}

export interface HealthResponse {
  status: string;
  timestamp: string;
  service: string;
  storage: string;
  starting_level: number;
  networks: RpcNetworkStatus;
}

export interface ChatMessage {
  id: string;
  channel: string;
  sender: string;
  recipient?: string | null;
  message: string;
  isEncrypted?: boolean;
  canDecrypt?: boolean;
  decryptionError?: string;
  timestamp: string;
}
