from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("netprobe", "0007_auto_20260415_1600"),
    ]

    operations = [
        migrations.AddField(
            model_name="netprobebatchtask",
            name="region_codes_text",
            field=models.TextField(default="[]", verbose_name="地区列表"),
        ),
    ]
