import api, { apiError } from './client'

export const aiDetectionApi = {
  async getSchema() {
    const { data } = await api.get('/ai-detection/schema')
    return data
  },
  async getModels() {
    const { data } = await api.get('/ai-detection/models')
    return data
  },
  async getModelByKey(key) {
    const { data } = await api.get(`/ai-detection/models/${encodeURIComponent(key)}`)
    return data
  },
  async predict({ features, dataset_id, task }) {
    const { data } = await api.post('/ai-detection/predict', { features, dataset_id, task })
    return data
  },
  async predictBatch({ features_list, dataset_id, task }) {
    const { data } = await api.post('/ai-detection/predict/batch', { features_list, dataset_id, task })
    return data
  },
  async analyze({ features, dataset_id, task, all_features }) {
    const { data } = await api.post('/ai-detection/analyze', { features, dataset_id, task, all_features })
    return data
  },
  async analyzeBatch({ features_list, dataset_id, task }) {
    const { data } = await api.post('/ai-detection/analyze/batch', { features_list, dataset_id, task })
    return data
  },
  async getPredictions({ dataset_id, task, search, limit = 100 } = {}) {
    const params = new URLSearchParams()
    if (dataset_id) params.set('dataset_id', dataset_id)
    if (task) params.set('task', task)
    if (search) params.set('search', search)
    params.set('limit', String(limit))
    const { data } = await api.get(`/ai-detection/predictions?${params.toString()}`)
    return data
  },
  async getPrediction(id) {
    const { data } = await api.get(`/ai-detection/predictions/${encodeURIComponent(id)}`)
    return data
  },
}

export { apiError }
