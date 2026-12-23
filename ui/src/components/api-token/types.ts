// Shared type for the local form state across api-token sub-components.
export interface TokenFormData {
  name: string;
  permissions: string[];
  allowed_ips: string;
  expires_in: string;
}

export const initialFormData: TokenFormData = {
  name: '',
  permissions: [],
  allowed_ips: '',
  expires_in: '30d',
};
