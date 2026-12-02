from django.db import models

class DigData(models.Model):
    domain_name = models.CharField(max_length=255)
    dns_server_ip = models.CharField(max_length=50)
    dig_a = models.TextField(null=True, blank=True)
    dig_aaaa = models.TextField(null=True, blank=True)
    dig_ns = models.TextField(null=True, blank=True)
    dig_mx = models.TextField(null=True, blank=True)
    dig_cname = models.TextField(null=True, blank=True)
    dig_txt = models.TextField(null=True, blank=True)
    dig_ptr = models.TextField(null=True, blank=True)
    dig_soa_server = models.CharField(max_length=255, null=True, blank=True)
    dig_soa_email = models.CharField(max_length=255, null=True, blank=True)
    dig_soa_serial = models.BigIntegerField(null=True, blank=True)
    dig_soa_refresh = models.IntegerField(null=True, blank=True)
    dig_soa_retry = models.IntegerField(null=True, blank=True)
    dig_soa_expire = models.IntegerField(null=True, blank=True)
    dig_soa_ttl = models.IntegerField(null=True, blank=True)
    dig_srv = models.TextField(null=True, blank=True)
    query_time = models.DateTimeField(null=True, blank=True)
    response_code = models.CharField(max_length=10, null=True, blank=True)

    class Meta:
        db_table = 'dig_data'  # 确保与数据库中的表名一致
class PingData(models.Model):
    domain_name = models.CharField(max_length=255)
    server_ip = models.CharField(max_length=50)
    ping_result = models.CharField(max_length=50)
    ping_rtt = models.TextField(null=True, blank=True)
    rtt_min = models.TextField(null=True, blank=True)
    rtt_max = models.TextField(null=True, blank=True)
    ping_ttl = models.IntegerField(null=True, blank=True)
    ping_loss = models.FloatField(null=True, blank=True)
    packet_sent = models.IntegerField(null=True, blank=True)
    packet_received = models.IntegerField(null=True, blank=True)
    query_status = models.CharField(max_length=10, null=True, blank=True)
    query_time = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'ping_data'  # 确保与数据库中的表名一致

class WhoisData(models.Model):
    domain_name = models.CharField(max_length=255)
    registrant_name = models.CharField(max_length=255, null=True, blank=True)
    registrant_email = models.CharField(max_length=255, null=True, blank=True)
    registrar_name = models.CharField(max_length=255, null=True, blank=True)
    registrar_contact = models.CharField(max_length=255, null=True, blank=True)
    domain_status = models.TextField(null=True, blank=True)
    dnssec_status = models.TextField(null=True, blank=True)
    creation_date = models.TextField(null=True, blank=True)
    expiration_date = models.TextField(null=True, blank=True)
    query_time = models.TextField(null=True, blank=True)

    class Meta:
        db_table = 'whois_data'  # 确保与数据库中的表名一致
