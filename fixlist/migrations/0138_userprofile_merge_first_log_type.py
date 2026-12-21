from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0137_forum_username_case_insensitive'),
    ]

    operations = [
        migrations.AddField(
            model_name='userprofile',
            name='merge_first_log_type',
            field=models.CharField(
                choices=[('Addition', 'Addition first'), ('FRST', 'FRST first')], default='Addition', max_length=16,
            ),
        ),
    ]
