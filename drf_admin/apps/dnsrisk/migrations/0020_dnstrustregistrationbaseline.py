# Generated manually for registration baseline

from django.db import migrations, models
import dnsrisk.models


class Migration(migrations.Migration):

    dependencies = [
        ('dnsrisk', '0019_auto_20261221_1653'),
    ]

    operations = [
        migrations.CreateModel(
            name='DnsTrustRegistrationBaseline',
            fields=[
                ('id', models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('create_time', models.DateTimeField(auto_now_add=True, verbose_name='创建时间')),
                ('update_time', models.DateTimeField(auto_now=True, verbose_name='更新时间')),
                ('environment', models.CharField(choices=[('prod', '生产'), ('lab', '靶场')], default='prod', max_length=16, verbose_name='环境')),
                ('domain', models.CharField(max_length=255, verbose_name='主域名')),
                ('registrar', models.CharField(blank=True, default='', max_length=255, verbose_name='注册商')),
                ('registry', models.CharField(blank=True, default='', max_length=255, verbose_name='注册局')),
                ('statuses_text', models.TextField(default='[]', verbose_name='域名状态')),
                ('ns_names_text', models.TextField(default='[]', verbose_name='注册 NS 名称')),
                ('expires_at', models.CharField(blank=True, default='', max_length=64, verbose_name='到期时间')),
                ('egress_version', models.CharField(blank=True, default='', max_length=64, verbose_name='采集出口版本')),
                ('captured_at', models.DateTimeField(blank=True, null=True, verbose_name='采集时间')),
                ('enabled', models.BooleanField(default=True, verbose_name='启用状态')),
                ('notes', models.TextField(blank=True, default='', verbose_name='备注')),
            ],
            options={
                'verbose_name': '域名注册信息基线',
                'verbose_name_plural': '域名注册信息基线',
                'db_table': 'dnsrisk_trust_registration_baseline',
                'ordering': ('environment', 'domain'),
                'unique_together': {('environment', 'domain')},
            },
            bases=(models.Model, dnsrisk.models.JsonTextMixin),
        ),
    ]
