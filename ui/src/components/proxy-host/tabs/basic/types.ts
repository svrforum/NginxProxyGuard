import type { CreateProxyHostRequest } from '../../../../types/proxy-host'
import type { FormErrors } from '../../types'

/** What every part of the Basic tab gets from the form. */
export interface BasicPartProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  errors: FormErrors
  setErrors: React.Dispatch<React.SetStateAction<FormErrors>>
}
