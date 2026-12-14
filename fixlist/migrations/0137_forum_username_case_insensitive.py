"""Forum usernames are case-insensitive (fixlist/forum_names.py): Lower
indexes for the lookups, and a case's other usernames unique ignoring case."""

from django.db import migrations, models
import django.db.models.functions.text


class Migration(migrations.Migration):

    dependencies = [
        ('fixlist', '0136_drop_case_variant_extra_usernames'),
    ]

    operations = [
        migrations.RemoveConstraint(
            model_name='infectioncaseusername',
            name='infection_case_username_unique',
        ),
        migrations.AddIndex(
            model_name='infectioncase',
            index=models.Index(django.db.models.functions.text.Lower('username'), name='infectioncase_username_ci'),
        ),
        migrations.AddIndex(
            model_name='infectioncaseusername',
            index=models.Index(django.db.models.functions.text.Lower('username'), name='infectioncaseusername_ci'),
        ),
        migrations.AddIndex(
            model_name='uploadedlog',
            index=models.Index(django.db.models.functions.text.Lower('forum_username'), name='uploadedlog_forum_name_ci'),
        ),
        migrations.AddConstraint(
            model_name='infectioncaseusername',
            constraint=models.UniqueConstraint(models.F('case'), django.db.models.functions.text.Lower('username'), name='infection_case_username_ci_unique'),
        ),
    ]
