from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0139_frst_detection_in_merged_logs'),
    ]

    operations = [
        migrations.AddField(
            model_name='userprofile',
            name='off_rule_statuses',
            field=models.CharField(blank=True, default='', max_length=16),
        ),
    ]
