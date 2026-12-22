import { ConfirmModal } from '#components'

export function useConfirm() {
  const modal = useOverlay().create(ConfirmModal, { destroyOnClose: true })
  return async (title: string, description: string, action = 'Delete') =>
    await modal.open({ title, description, action }).result
}
