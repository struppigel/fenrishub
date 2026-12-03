"""Permission checks for uploaded logs and other resources."""
from django.contrib.auth.models import User
from .models import UploadedLog


def user_can_delete_uploaded_log(user: User, uploaded_log: UploadedLog) -> bool:
    """
    Check if user can delete an uploaded log.
    
    User can delete if:
    - Log is in general channel (recipient_user is None), OR
    - Log is assigned to the user
    """
    return uploaded_log.recipient_user_id is None or uploaded_log.recipient_user_id == user.id


def user_can_restore_uploaded_log(user: User, uploaded_log: UploadedLog) -> bool:
    """Whoever may delete a log may restore it; moderators may also restore any
    log the spam filter trashed, so a mistaken spam rule can always be undone."""
    if user_can_delete_uploaded_log(user, uploaded_log):
        return True
    from .views.guest import is_moderator

    return uploaded_log.is_spam and is_moderator(user)


def user_can_rename_uploaded_log(user: User, uploaded_log: UploadedLog) -> bool:
    """Staff may rename any log's forum user; other helpers only unassigned
    logs (general channel) and logs assigned to themselves."""
    return user.is_staff or user_can_delete_uploaded_log(user, uploaded_log)
