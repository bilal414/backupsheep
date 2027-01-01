from __future__ import unicode_literals
import os
from celery import Celery
from django.apps import apps
from backupsheep.celery_security import install_task_security

# set the default Django settings module for the 'celery' program.
# This is already done by settings file.
from django.conf import settings

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'backupsheep.settings')


class BackupSheepCelery(Celery):
    def send_task(self, name, *args, **options):
        # Task.apply_async() takes ignore_result from the task, but sending by name
        # defaults it to False. The worker would then write to the result tables,
        # which no lane may access, and fail before the task body runs.
        options.setdefault('ignore_result', self.conf.task_ignore_result)
        return super().send_task(name, *args, **options)


app = BackupSheepCelery(
    'backupsheep',
    task_cls='backupsheep.celery_security:AuthenticatedTask',
)
install_task_security()

# Using a string here means the worker don't have to serialize
# the configuration object to child processes.
# - namespace='CELERY' means all celery-related configuration keys
#   should have a `CELERY_` prefix.
app.config_from_object('django.conf:settings', namespace='CELERY')

# Load task modules from all registered Django app configs.
# https://stackoverflow.com/questions/47630459/celery-does-not-registering-tasks
app.config_from_object(settings)
# app.conf.update(
# )
app.autodiscover_tasks(lambda: [n.name for n in apps.get_app_configs()])
