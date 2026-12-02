from rest_framework import serializers

from dnslab.catalog import DEFAULT_SCALE, DYNAMIC_SCENARIOS, QUERY_SERVER_MODES, SCALE_PRESETS


class DnsLabStartSerializer(serializers.Serializer):
    scale = serializers.ChoiceField(choices=tuple((key, key) for key in SCALE_PRESETS), required=False, default=DEFAULT_SCALE)


class DnsLabScenarioChangeSerializer(serializers.Serializer):
    action = serializers.ChoiceField(choices=(("activate", "activate"), ("restore", "restore")))

    def validate(self, attrs):
        if self.context.get("scenario_code") not in DYNAMIC_SCENARIOS:
            raise serializers.ValidationError({"scenario": "该场景不支持动态切换"})
        return attrs


class DnsLabQuerySerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255)
    record_type = serializers.ChoiceField(choices=(("A", "A"), ("AAAA", "AAAA"), ("NS", "NS"), ("TXT", "TXT"), ("AXFR", "AXFR")))
    transport = serializers.ChoiceField(choices=(("udp", "udp"), ("tcp", "tcp")), required=False, default="udp")
    server_mode = serializers.ChoiceField(choices=tuple((key, key) for key in QUERY_SERVER_MODES), required=False, default="resolver")
    edns = serializers.BooleanField(required=False, default=True)
    dnssec = serializers.BooleanField(required=False, default=False)

    def validate_name(self, value):
        value = value.strip().rstrip(".")
        if not value:
            raise serializers.ValidationError("查询名称不能为空")
        return value

    def validate(self, attrs):
        if attrs["record_type"] == "AXFR" and attrs["transport"] != "tcp":
            raise serializers.ValidationError({"transport": "AXFR 仅支持 TCP"})
        return attrs


class DnsLabDemoRunCreateSerializer(serializers.Serializer):
    seed = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class DnsMidtermReviewRunCreateSerializer(serializers.Serializer):
    seed = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    autoStart = serializers.BooleanField(required=False, default=False)
