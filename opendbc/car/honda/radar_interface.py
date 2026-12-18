#!/usr/bin/env python3
from opendbc.can import CANParser
from opendbc.car import Bus, structs
from opendbc.car.interfaces import RadarInterfaceBase
from opendbc.car.honda.bosch_a_radar import BoschARadar, bosch_a_radar_platform
from opendbc.car.honda.values import DBC
from opendbc.sunnypilot.car.honda.values_ext import HondaFlagsSP

# Bosch-A object bank: card runs at 100 Hz. If the decoder has produced nothing for this many frames, empty
# RadarData is published at 20 Hz so radard keeps running on vision, as it does with no radar parser at all.
BOSCH_A_KEEPALIVE_AFTER_FRAMES = 25


def _create_nidec_can_parser(car_fingerprint):
  radar_messages = [0x400] + list(range(0x430, 0x43A)) + list(range(0x440, 0x446))
  messages = [(m, 20) for m in radar_messages]
  return CANParser(DBC[car_fingerprint][Bus.radar], messages, 1)


class RadarInterface(RadarInterfaceBase):
  def __init__(self, CP, CP_SP):
    super().__init__(CP, CP_SP)
    self.radar_fault = False
    self.radar_wrong_config = False

    # Bosch-A object bank decoder, only with the HondaBoschRadarTracks setting on (HondaFlagsSP.BOSCH_RADAR_TRACKS)
    self.bosch_a: BoschARadar | None = None
    self.v_ego: float | None = None  # set by card before each update; the Bosch-A decoder's reversing-coast bound reads it
    self._bosch_a_last_out_frame = 0
    if CP_SP is not None and (int(CP_SP.flags) & HondaFlagsSP.BOSCH_RADAR_TRACKS) and bosch_a_radar_platform(CP.carFingerprint):
      self.bosch_a = BoschARadar(CP, CP_SP)
      self.rcp = self.bosch_a.rcp
      self.trigger_msg = self.bosch_a.trigger_msg
      return

    # Nidec only. Bosch without the object bank decoder gets no points
    self.rcp = None if CP.radarUnavailable else _create_nidec_can_parser(CP.carFingerprint)
    self.trigger_msg = 0x445

  @property
  def point_statuses(self) -> dict[int, int] | None:
    """Bosch-A F0 STATUS per published track id, or None when the object bank decoder is off."""
    return self.bosch_a.point_statuses if self.bosch_a is not None else None

  def update(self, can_strings):
    if self.bosch_a is None:
      return super().update(can_strings)

    self.frame += 1
    self.bosch_a.v_ego = self.v_ego
    ret = self.bosch_a.update(can_strings)
    if ret is not None:
      self._bosch_a_last_out_frame = self.frame
      # The decoder is an opt-in extra on a car that otherwise drives on vision. A quiet or faulty object
      # bank must degrade to "no radar points", not raise a CAN error or radar fault that ends the drive.
      ret.errors.canError = False
      ret.errors.radarFault = False
      ret.errors.wrongConfig = False
      ret.errors.radarUnavailableTemporary = False
      return ret
    if self.frame - self._bosch_a_last_out_frame >= BOSCH_A_KEEPALIVE_AFTER_FRAMES and self.frame % 5 == 0:
      return structs.RadarData()
    return None

  def _update(self, rcp, updated_messages):
    ret = structs.RadarData()

    for ii in sorted(updated_messages):
      cpt = rcp.vl[ii]
      if ii == 0x400:
        # check for radar faults
        self.radar_fault = cpt['RADAR_STATE'] != 0x79
        self.radar_wrong_config = cpt['RADAR_STATE'] == 0x69
      elif cpt['LONG_DIST'] < 255:
        if ii not in self.pts or cpt['NEW_TRACK']:
          self.pts[ii] = structs.RadarData.RadarPoint()
          self.pts[ii].trackId = self.track_id
          self.track_id += 1
        self.pts[ii].dRel = cpt['LONG_DIST']  # from front of car
        self.pts[ii].yRel = -cpt['LAT_DIST']  # in car frame's y axis, left is positive
        self.pts[ii].vRel = cpt['REL_SPEED']
      else:
        if ii in self.pts:
          del self.pts[ii]

    if not rcp.can_valid:
      ret.errors.canError = True
    if self.radar_fault:
      ret.errors.radarFault = True
    if self.radar_wrong_config:
      ret.errors.wrongConfig = True

    ret.points = list(self.pts.values())

    return ret
